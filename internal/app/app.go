// Package app assembles and runs the audit proxy process.
package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"llmapi-logger/internal/agentaccess"
	archiverunner "llmapi-logger/internal/archive/runner"
	"llmapi-logger/internal/audit"
	"llmapi-logger/internal/audit/staging"
	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/config"
	"llmapi-logger/internal/contentpolicy"
	"llmapi-logger/internal/insights"
	"llmapi-logger/internal/insights/models"
	"llmapi-logger/internal/interceptor"
	"llmapi-logger/internal/newapi"
	"llmapi-logger/internal/orgreport"
	"llmapi-logger/internal/parser"
	"llmapi-logger/internal/parser/builtin"
	"llmapi-logger/internal/parser/handover"
	"llmapi-logger/internal/proxy"
	"llmapi-logger/internal/query"
	"llmapi-logger/internal/retention"
	"llmapi-logger/internal/routing"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/sessionanalysis"
	"llmapi-logger/internal/storage"
	"llmapi-logger/internal/uaguard"
	"llmapi-logger/internal/web"
)

const (
	newAPIUserCatalogRefreshInterval = 5 * time.Minute
	newAPIManagementTimeout          = 10 * time.Second
)

// App owns the stage-one data-plane HTTP server.
type App struct {
	server          *http.Server
	adminServer     *web.Server
	adminAddress    string
	parserWorker    *parser.Worker
	derivedBatcher  *derivedBatcher
	callerWorker    *newapi.Worker
	userAgentRules  uaguard.RuleSet
	contentPolicies contentpolicy.RuleSet
	orgReports      *orgreport.Service
	retention       *retention.Runner
	archive         *archiverunner.Runner
	sessionRunner   *sessionanalysis.Runner
	agentAccess     *agentaccess.Service
	auditSink       audit.Sink
	auditManager    *audit.Manager
	auditStore      runtimeStore
	auditStager     *staging.Stager
	cipher          security.Cipher
	newAPIClient    *newapi.Client
	mode            string
	logger          *slog.Logger
	shutdownTimeout time.Duration

	userRefreshInterval time.Duration

	parserHealthy atomic.Bool
	callerHealthy atomic.Bool
	closeOnce     sync.Once
	closeErr      error
}

// Load reads, validates, and assembles one application from a config file.
func Load(path string, logger *slog.Logger) (*App, error) {
	return LoadContext(context.Background(), path, logger)
}

// LoadContext reads, validates, and assembles one application while allowing
// a potentially long database integrity verification to be cancelled by the
// process lifecycle context.
func LoadContext(ctx context.Context, path string, logger *slog.Logger) (*App, error) {
	configuration, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	return NewContext(ctx, configuration, logger)
}

// ValidateConfig runs all stage-one construction checks without binding a
// listener or contacting NewAPI.
func ValidateConfig(path string) error {
	configuration, err := config.Load(path)
	if err != nil {
		return err
	}
	if _, _, _, _, err = assembleDataPlane(configuration); err != nil {
		return err
	}
	if err := validateInsights(configuration.Insights); err != nil {
		return err
	}
	if _, err := loadSessionAnalysisVocabulary(configuration.SessionAnalysis); err != nil {
		return err
	}
	return nil
}

// loadSessionAnalysisVocabulary returns nil when session analysis is disabled,
// so a disabled deployment never reads the override file.
func loadSessionAnalysisVocabulary(configuration config.SessionAnalysisConfig) (*sessionanalysis.Vocabulary, error) {
	if !configuration.Enabled {
		return nil, nil
	}
	vocabulary, err := sessionanalysis.LoadVocabulary(configuration.VocabularyFile)
	if err != nil {
		return nil, fmt.Errorf("load session analysis vocabulary: %w", err)
	}
	return vocabulary, nil
}

// assembleSessionAnalysis wires the daily batch and its management API. It
// returns nils when the feature is off or its prerequisites are unavailable.
//
// projects is the organisation report service, nil when org reports are off.
// With it, sessions are booked to projects, service principals keep signals
// only, and days and weeks follow org_reports.timezone instead of the process
// time zone (doc 24 section 4).
func assembleSessionAnalysis(configuration config.Config, store runtimeStore, loader sessionanalysis.ConversationLoader, cipher security.Cipher, insightsVocabulary *insights.Vocabulary, fingerprints *security.AnalysisFingerprinter, projects *orgreport.Service, logger *slog.Logger) (*sessionanalysis.Runner, *sessionanalysis.QueryService, *sessionanalysis.SettingsService, error) {
	fileSection := configuration.SessionAnalysis
	if !fileSection.Enabled || store == nil || loader == nil || cipher == nil || insightsVocabulary == nil || fingerprints == nil {
		return nil, nil, nil, nil
	}
	// Settings saved from the management UI override the file for the fields
	// the page edits; an unusable saved section is ignored with a warning.
	loadContext, cancelLoad := context.WithTimeout(context.Background(), savedSettingsTimeout)
	analysis := sessionanalysis.LoadEffectiveConfig(loadContext, fileSection, store, cipher, logger)
	cancelLoad()
	runner, service, err := assembleSessionAnalysisWith(configuration, analysis, store, loader, cipher, insightsVocabulary, fingerprints, projects, logger)
	if err != nil {
		return nil, nil, nil, err
	}
	settings, err := sessionanalysis.NewSettingsService(fileSection, store, cipher, runner, service, logger)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("assemble session analysis settings: %w", err)
	}
	return runner, service, settings, nil
}

// savedSettingsTimeout bounds reading the saved settings at startup.
const savedSettingsTimeout = 10 * time.Second

// assembleSessionAnalysisWith builds the batch and the query service from the
// effective section: the file's, with saved settings laid over it.
func assembleSessionAnalysisWith(configuration config.Config, analysis config.SessionAnalysisConfig, store runtimeStore, loader sessionanalysis.ConversationLoader, cipher security.Cipher, insightsVocabulary *insights.Vocabulary, fingerprints *security.AnalysisFingerprinter, projects *orgreport.Service, logger *slog.Logger) (*sessionanalysis.Runner, *sessionanalysis.QueryService, error) {
	vocabulary, err := loadSessionAnalysisVocabulary(analysis)
	if err != nil {
		return nil, nil, err
	}
	var model sessionanalysis.Completer
	modelName := ""
	if analysis.LLM.Enabled {
		client, err := sessionanalysis.NewLLMClient(analysis.LLM, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("assemble session analysis model client: %w", err)
		}
		model, modelName = client, client.Model()
	}
	var resolver sessionanalysis.ProjectResolver
	var location *time.Location
	weekStartsSunday := false
	if projects != nil {
		resolver = projects
		zone, err := config.OrgLocation(configuration.OrgReports.Timezone)
		if err != nil {
			return nil, nil, fmt.Errorf("assemble session analysis time zone: %w", err)
		}
		weekStart, err := config.OrgWeekStart(configuration.OrgReports.WeekStart)
		if err != nil {
			return nil, nil, fmt.Errorf("assemble session analysis week start: %w", err)
		}
		location, weekStartsSunday = zone, weekStart == time.Sunday
	}
	runner, err := sessionanalysis.NewRunner(sessionanalysis.Options{
		Projects:         resolver,
		Location:         location,
		WeekStartsSunday: weekStartsSunday,
		Config:           analysis,
		RetentionDays:    configuration.RetentionDays,
		Store:            store,
		Loader:           loader,
		Vocabulary:       vocabulary,
		Insights:         insightsVocabulary,
		Fingerprints:     fingerprints,
		Cipher:           cipher,
		LLM:              model,
		ClientLabels:     insightsVocabulary.ClientLabels(),
		Logger:           logger,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("assemble session analysis runner: %w", err)
	}
	service, err := sessionanalysis.NewQueryService(store, runner, cipher, modelName)
	if err != nil {
		return nil, nil, fmt.Errorf("assemble session analysis service: %w", err)
	}
	if resolver != nil {
		service.UseProjects(resolver)
		service.UseCalendar(location, weekStartsSunday)
	}
	return runner, service, nil
}

// validateInsights loads every insights override so that --validate-config
// rejects what startup would reject. Disabled insights read nothing.
func validateInsights(configuration config.InsightsConfig) error {
	if !configuration.Enabled {
		return nil
	}
	if _, err := loadInsightsVocabulary(configuration); err != nil {
		return err
	}
	if _, err := models.Load(configuration.ContextWindows); err != nil {
		return fmt.Errorf("load insights context windows: %w", err)
	}
	return nil
}

// warnWeakAdminToken logs once at startup when admin_token is shorter than
// recommended. Neither the token nor its length is logged.
func warnWeakAdminToken(configuration config.Config, logger *slog.Logger) {
	if !configuration.WeakAdminToken() {
		return
	}
	logger.Warn("admin_token is shorter than recommended; use a long random value",
		"config_key", "admin_token",
		"recommended_min_bytes", config.RecommendedAdminTokenBytes,
		"error_category", "weak_admin_token",
	)
}

// warnDeprecatedInsights logs once at startup that insights.pricing_file no
// longer has any effect (doc/features/21-newapi-billing.md). The path itself
// is not logged.
func warnDeprecatedInsights(configuration config.InsightsConfig, logger *slog.Logger) {
	if configuration.PricingFile == "" {
		return
	}
	logger.Warn("insights.pricing_file is deprecated and ignored; cost comes from NewAPI billing",
		"config_key", "insights.pricing_file",
		"error_category", "deprecated_config",
	)
}

// loadInsightsVocabulary returns nil when insights are disabled, so a disabled
// deployment never reads the override file.
func loadInsightsVocabulary(configuration config.InsightsConfig) (*insights.Vocabulary, error) {
	if !configuration.Enabled {
		return nil, nil
	}
	vocabulary, err := insights.LoadVocabulary(configuration.VocabularyFile)
	if err != nil {
		return nil, fmt.Errorf("load insights vocabulary: %w", err)
	}
	return vocabulary, nil
}

// uiVocabulary is the vocabulary the management UI classifies text with: the
// loaded insights vocabulary, or the embedded default when insights are
// disabled (a disabled deployment still never reads the override file).
func uiVocabulary(loaded *insights.Vocabulary) *insights.Vocabulary {
	if loaded != nil {
		return loaded
	}
	return insights.DefaultVocabulary()
}

// installInsights wires the analyzer into the parser worker: it narrows the
// decrypted request headers to the vocabulary allowlist and links each parsed
// audit with the analysis fingerprinter.
func installInsights(worker *parser.Worker, store runtimeStore, batcher *derivedBatcher, cipher security.Cipher, vocabulary *insights.Vocabulary, fingerprints *security.AnalysisFingerprinter) error {
	if worker == nil || vocabulary == nil {
		return nil
	}
	if fingerprints == nil {
		return errors.New("insights: analysis fingerprinter unavailable")
	}
	runner, err := insights.NewRunner(wrapAnalysisStore(store, batcher), cipher, vocabulary, fingerprints)
	if err != nil {
		return err
	}
	linkCache := insights.NewMemoryLinkCache(0, 0, 0)
	var effectiveCache insights.LinkCache = linkCache
	if batcher != nil {
		batcher.SetOnAnalysisPersistFailed(func(auditIDs []string) {
			linkCache.InvalidateAll()
			for _, id := range auditIDs {
				worker.RequeueAnalysis(id)
			}
		})
		effectiveCache = batcher.wrapLinkCache(linkCache)
	}
	runner.SetLinkCache(effectiveCache)
	if prunable, ok := store.(interface{ SetOnAnalysisPruned(func()) }); ok {
		prunable.SetOnAnalysisPruned(effectiveCache.InvalidateAll)
	}
	worker.SetHeaderAllowlist(vocabulary.HeaderAllowlist())
	worker.SetAnalyzer(runner)
	return nil
}

// installInlineFinalizer wires capture version 3 pre-commit inline
// parse+normalize+verify into the audit manager so normal completed requests
// commit a verified turn directly without writing raw body chunks to storage.
func installInlineFinalizer(manager *audit.Manager, store runtimeStore, cipher security.Cipher, worker *parser.Worker, logger *slog.Logger) {
	installInlineFinalizerWithTimeout(manager, store, cipher, worker, logger, parser.DefaultInlineTimeout)
}

func installInlineFinalizerWithTimeout(manager *audit.Manager, store runtimeStore, cipher security.Cipher, worker *parser.Worker, logger *slog.Logger, inlineTimeout time.Duration) {
	if manager == nil || store == nil || cipher == nil || worker == nil {
		return
	}
	if inlineTimeout <= 0 {
		inlineTimeout = parser.DefaultInlineTimeout
	}
	registry := builtin.Registry()
	metaStore, _ := store.(parser.ObjectMetaStore)
	objStore, _ := store.(interface {
		LookupAuditObjects(context.Context, [][]byte, [][]byte) ([]auditmodel.StoredContent, []auditmodel.StoredBinary, error)
	})
	manager.SetInlineFinalizer(func(ctx context.Context, auditRecord storage.ParserAudit, evidence *handover.Evidence) audit.InlineResult {
		if ctx == nil {
			ctx = context.Background()
		}
		inlineCtx, cancel := context.WithTimeout(ctx, inlineTimeout)
		defer cancel()
		var metaLookup auditmodel.ObjectMetaLookup
		if metaStore != nil {
			metaLookup = func(contentHashes, binaryHashes [][]byte) (map[string]auditmodel.StoredContentMeta, map[string]auditmodel.StoredBinaryMeta, error) {
				return metaStore.LookupAuditObjectMeta(inlineCtx, contentHashes, binaryHashes)
			}
		}
		var fallbackLookup auditmodel.ObjectLookup
		if objStore != nil {
			fallbackLookup = func(contentHashes, binaryHashes [][]byte) ([]auditmodel.StoredContent, []auditmodel.StoredBinary, error) {
				return objStore.LookupAuditObjects(inlineCtx, contentHashes, binaryHashes)
			}
		}
		outcome := parser.InlineParseAndNormalize(inlineCtx, auditRecord, evidence, parser.InlineOptions{
			Registry:        registry,
			Cipher:          cipher,
			HeaderAllowlist: worker.HeaderAllowlist(),
			MetaLookup:      metaLookup,
			FallbackLookup:  fallbackLookup,
			Timeout:         inlineTimeout,
			Logger:          logger,
		})
		if outcome.Fallback {
			return audit.InlineResult{}
		}
		savedStatus := outcome.ParsedAudit.Result.Status
		input := outcome.Input
		result := outcome.Result
		return audit.InlineResult{
			OK:          true,
			ParsedAudit: outcome.ParsedAudit,
			PostCommit: func(meta storage.AnalysisAuditMeta) {
				if !worker.HasAnalyzers() {
					clear(input.Request.Data)
					clear(input.Response.Data)
					return
				}
				parser.StripAnalyzedForQueue(&input, &result)
				charged := parser.AnalyzedPayloadBytes(input, result)
				if !manager.ReserveMemory(charged) {
					// Under global memory budget pressure, drop plaintext
					// immediately and register the audit with the backfill
					// worker so it is never stranded behind a covered
					// watermark.
					clear(input.Request.Data)
					clear(input.Response.Data)
					worker.RequeueAnalysis(meta.AuditID)
					worker.RequeueProjectIdentity(meta.AuditID)
					return
				}
				if !worker.SubmitAnalyzedWithRelease(auditRecord, &meta, input, result, savedStatus, func() {
					clear(input.Request.Data)
					clear(input.Response.Data)
					manager.ReleaseMemory(charged)
				}) {
					worker.RequeueAnalysis(meta.AuditID)
					worker.RequeueProjectIdentity(meta.AuditID)
				}
			},
		}
	})
}

// New assembles the route matcher, interceptor engine, and reverse proxy.
func New(configuration config.Config, logger *slog.Logger, options ...Option) (*App, error) {
	return NewContext(context.Background(), configuration, logger, options...)
}

// NewContext assembles the application using the caller's lifecycle context
// for startup database work. It deliberately adds no fixed deadline: full
// integrity verification grows with retained history and must either finish,
// fail validation, or be explicitly cancelled.
func NewContext(ctx context.Context, configuration config.Config, logger *slog.Logger, options ...Option) (*App, error) {
	return newContextWithStore(ctx, configuration, logger, openPostgres, options...)
}

func newContextWithStore(ctx context.Context, configuration config.Config, logger *slog.Logger, open storeOpener, options ...Option) (*App, error) {
	var seams assemblyOptions
	for _, option := range options {
		option(&seams)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("app startup canceled: %w", err)
	}
	if logger == nil {
		logger = slog.Default()
	}

	target, upstreamProxy, matcher, engine, err := assembleDataPlane(configuration)
	if err != nil {
		return nil, err
	}
	warnDeprecatedInsights(configuration.Insights, logger)
	warnWeakAdminToken(configuration, logger)
	warnArchiveMode(configuration, archiveFormatVersion(seams.archive), logger)
	newAPIClient, err := assembleNewAPIClient(configuration.NewAPI, upstreamProxy)
	if err != nil {
		return nil, fmt.Errorf("assemble NewAPI management client: %w", err)
	}
	vocabulary, err := loadInsightsVocabulary(configuration.Insights)
	if err != nil {
		return nil, err
	}

	runtime := assembleAuditWithStore(ctx, configuration, logger, open)
	if err := ctx.Err(); err != nil {
		if runtime.store != nil {
			_ = runtime.store.Close()
		}
		return nil, fmt.Errorf("app startup canceled: %w", err)
	}
	rulesContext, cancelRules := context.WithTimeout(ctx, 10*time.Second)
	var ruleRepository uaguard.Repository
	if runtime.store != nil {
		ruleRepository = runtime.store
	}
	userAgentRules, err := uaguard.New(rulesContext, ruleRepository)
	cancelRules()
	if err != nil {
		if runtime.store != nil {
			_ = runtime.store.Close()
		}
		return nil, fmt.Errorf("assemble user agent rules: %w", err)
	}
	engine, err = engine.WithGlobal(uaguard.InterceptorID, userAgentRules)
	if err != nil {
		if runtime.store != nil {
			_ = runtime.store.Close()
		}
		return nil, fmt.Errorf("assemble user agent interceptor: %w", err)
	}
	policyContext, cancelPolicy := context.WithTimeout(ctx, 10*time.Second)
	var policyRepository contentpolicy.Repository
	if runtime.store != nil {
		policyRepository = runtime.store
	}
	contentPolicies, err := contentpolicy.New(policyContext, policyRepository, logger)
	cancelPolicy()
	if err != nil {
		if runtime.store != nil {
			_ = runtime.store.Close()
		}
		return nil, fmt.Errorf("assemble content policy rules: %w", err)
	}
	engine, err = engine.WithGlobal(contentpolicy.InterceptorID, contentPolicies)
	if err != nil {
		if runtime.store != nil {
			_ = runtime.store.Close()
		}
		return nil, fmt.Errorf("assemble content policy interceptor: %w", err)
	}
	proxyOptions := proxy.Options{
		Audit:                 runtime.sink,
		UpstreamProxy:         upstreamProxy,
		ResponseHeaderTimeout: time.Duration(configuration.NewAPI.ResponseHeaderTimeoutSeconds) * time.Second,
		PreserveHost:          configuration.NewAPI.PreserveHost,
	}
	auditedProxy := proxy.NewWithOptions(target, matcher, engine, proxyOptions, logger)
	passthroughOptions := proxyOptions
	passthroughOptions.Audit = nil
	application := &App{
		server: &http.Server{
			Addr:              configuration.Listen,
			Handler:           newDataPlaneHandler(matcher, auditedProxy, proxy.NewPassthroughWithOptions(target, passthroughOptions, logger)),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		},
		adminAddress:    configuration.AdminListen,
		auditSink:       runtime.sink,
		auditManager:    runtime.manager,
		auditStore:      runtime.store,
		auditStager:     runtime.stager,
		cipher:          runtime.cipher,
		newAPIClient:    newAPIClient,
		userAgentRules:  userAgentRules,
		contentPolicies: contentPolicies,
		mode:            configuration.Mode,
		logger:          logger,
		shutdownTimeout: time.Duration(configuration.ShutdownTimeoutSeconds) * time.Second,

		userRefreshInterval: newAPIUserCatalogRefreshInterval,
	}

	var queryService *query.Service
	if runtime.store != nil && runtime.cipher != nil {
		queryService, err = query.New(runtime.store, runtime.cipher)
		if err != nil {
			_ = runtime.store.Close()
			return nil, fmt.Errorf("assemble query service: %w", err)
		}
		application.derivedBatcher = newDerivedBatcher(runtime.store, logger)
		application.parserWorker, err = parser.NewWorker(runtime.store, runtime.cipher, builtin.All(), logger)
		if err != nil {
			_ = application.closeComponents()
			return nil, fmt.Errorf("assemble parser worker: %w", err)
		}
		if err := installInsights(application.parserWorker, runtime.store, application.derivedBatcher, runtime.cipher, vocabulary, runtime.analysisFingerprints); err != nil {
			_ = application.closeComponents()
			return nil, fmt.Errorf("assemble insights analyzer: %w", err)
		}
		if vocabulary != nil {
			// Metadata-retention audits are backfilled from the
			// verified turn graph instead of released raw chunks.
			application.parserWorker.SetReconstructor(queryService)
		}
		if runtime.manager != nil {
			runtime.manager.SetCompletionNotifier(application.parserWorker.Notify)
			// The parse does not read back: committed audits go to the worker
			// with the plaintext their session still holds.
			runtime.manager.SetHandover(application.parserWorker.Submit)
			installInlineFinalizer(runtime.manager, runtime.store, runtime.cipher, application.parserWorker, logger)
		}
		if newAPIClient != nil {
			application.callerWorker, err = newapi.NewWorker(runtime.store, newAPIClient, logger)
			if err != nil {
				_ = application.closeComponents()
				return nil, fmt.Errorf("assemble NewAPI caller worker: %w", err)
			}
			if runtime.manager != nil {
				runtime.manager.SetCallerNotifier(application.callerWorker.Notify)
			}
		}
	}
	// --- context insights (WP2) ---
	var insightsService web.InsightsQuery
	if configuration.Insights.Enabled && runtime.store != nil && runtime.cipher != nil {
		windows, err := models.Load(configuration.Insights.ContextWindows)
		if err != nil {
			_ = application.closeComponents()
			return nil, fmt.Errorf("load insights context windows: %w", err)
		}
		// Billing needs the NewAPI management credential; without it every
		// request is unbilled by construction, which the UI says explicitly.
		service, err := query.NewInsights(runtime.store, runtime.cipher, windows, newAPIClient != nil, vocabulary.ClientLabels())
		if err != nil {
			_ = application.closeComponents()
			return nil, fmt.Errorf("assemble insights service: %w", err)
		}
		insightsService = service
	}
	// --- end context insights (WP2) ---
	// Organisation reports stay entirely unassembled when disabled: no
	// extractor, no job, no routes (doc/features/23-org-project-reports.md).
	var orgService web.OrgReports
	if configuration.OrgReports.Enabled && insightsService != nil {
		service, err := assembleOrgReports(orgAssembly{
			ctx: ctx, configuration: configuration, logger: logger, store: runtime.store, batcher: application.derivedBatcher, cipher: runtime.cipher,
			vocabulary: vocabulary, fingerprints: runtime.analysisFingerprints, worker: application.parserWorker,
		})
		if err != nil {
			_ = application.closeComponents()
			return nil, fmt.Errorf("assemble org reports: %w", err)
		}
		application.orgReports = service
		orgService = service
	}
	var sessionAnalysisService web.SessionAnalysisQuery
	var sessionAnalysisSettings web.SessionAnalysisSettings
	if queryService != nil {
		runner, service, settings, err := assembleSessionAnalysis(configuration, runtime.store, queryService, runtime.cipher, vocabulary, runtime.analysisFingerprints, application.orgReports, logger)
		if err != nil {
			_ = application.closeComponents()
			return nil, err
		}
		application.sessionRunner = runner
		if service != nil {
			sessionAnalysisService = service
		}
		if settings != nil {
			sessionAnalysisSettings = settings
		}
	}
	// Guard 2 of 5.7: with the archive on, nothing is deleted without being
	// archived first, so retention's direct delete is not assembled.
	if runtime.store != nil && configuration.RetentionDays > 0 && !configuration.Archive.Enabled() {
		application.retention, err = retention.New(runtime.store, configuration.RetentionDays, logger)
		if err != nil {
			_ = application.closeComponents()
			return nil, fmt.Errorf("assemble retention runner: %w", err)
		}
	}
	application.archive = assembleArchive(configuration, runtime, queryService, seams.archive, logger)
	warnDirectDeleteResumed(ctx, configuration, runtime.store, logger)

	developerLogin := developerLoginOptions(configuration, runtime.fingerprints)
	// Agent access stays entirely unassembled when disabled: no service, no
	// in-memory state, and the facade answers FEATURE_DISABLED.
	agentAccess, err := assembleAgentAccess(configuration, runtime.store, developerLogin, logger)
	if err != nil {
		_ = application.closeComponents()
		return nil, fmt.Errorf("assemble agent access: %w", err)
	}
	// Closed with the other components: its background work (a retried
	// token revocation) ends before the store is closed.
	application.agentAccess = agentAccess
	agentDist := assembleAgentDist(configuration, agentAccess, seams.agentPackageDir, logger)
	captureSettings, err := assembleCaptureSettings(ctx, configuration, runtime, logger)
	if err != nil {
		_ = application.closeComponents()
		return nil, err
	}

	application.adminServer, err = web.NewServer(configuration.AdminListen, web.Options{
		AdminToken: configuration.AdminToken,
		Developer:  developerLogin,
		Query:      queryService,
		Insights:   insightsService, // context insights (WP2)
		Users:      newAPIClient,
		Rules:      userAgentRules,
		Policies:   contentPolicies,
		Org:        orgService,
		Assets:     web.EmbeddedAssets(),
		Readiness:  application.readiness,
		Logger:     logger,

		SessionAnalysis:         sessionAnalysisService,
		SessionAnalysisSettings: sessionAnalysisSettings,
		CaptureSettings:         captureSettings,

		InjectedUserTextPrefixes: uiVocabulary(vocabulary).InjectedUserTextPrefixes(),

		AgentAccess:    agentAccess,
		AgentDist:      agentDist,
		AgentPublicURL: configuration.AgentAccess.PublicURL,
		RetentionDays:  configuration.RetentionDays,
	})
	if err != nil {
		_ = application.closeComponents()
		return nil, fmt.Errorf("assemble admin server: %w", err)
	}
	return application, nil
}

// Run serves until the context is cancelled or the server fails. Cancellation
// initiates a bounded graceful shutdown.
func (application *App) Run(ctx context.Context) error {
	if application == nil || application.server == nil {
		return errors.New("app: nil application")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	defer application.closeComponents()
	stopUserCatalog := application.startUserCatalog(ctx)
	defer stopUserCatalog()
	if application.auditManager != nil {
		application.auditManager.StartGapFlusher(ctx)
	}
	if application.retention != nil {
		application.retention.Start(ctx)
	}
	if application.sessionRunner != nil {
		application.sessionRunner.Start(ctx)
	}
	if application.archive != nil {
		application.archive.Start(ctx)
	}

	if application.parserWorker != nil {
		if err := application.parserWorker.Start(ctx); err != nil {
			application.logger.Warn("parser worker unavailable", "error_category", "parser_start_failed")
		} else {
			application.parserHealthy.Store(true)
		}
	}
	if application.callerWorker != nil {
		if err := application.callerWorker.Start(ctx); err != nil {
			application.logger.Warn("NewAPI caller worker unavailable", "error_category", "caller_worker_start_failed")
		} else {
			application.callerHealthy.Store(true)
		}
	}
	application.startIntegrityVerification(ctx)

	dataListener, err := net.Listen("tcp", application.server.Addr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", application.server.Addr, err)
	}
	adminListener, err := net.Listen("tcp", application.adminAddress)
	if err != nil {
		_ = dataListener.Close()
		return fmt.Errorf("listen on admin %s: %w", application.adminAddress, err)
	}
	application.logger.Info("audit proxy listening", "address", dataListener.Addr().String())
	application.logger.Info("audit admin listening", "address", adminListener.Addr().String())

	type serveResult struct {
		name string
		err  error
	}
	serveResults := make(chan serveResult, 2)
	go func() {
		serveResults <- serveResult{name: "data", err: application.server.Serve(dataListener)}
	}()
	go func() {
		serveResults <- serveResult{name: "admin", err: application.adminServer.Serve(adminListener)}
	}()

	received := 0
	var runErr error
	select {
	case result := <-serveResults:
		received++
		if result.err != nil && !errors.Is(result.err, http.ErrServerClosed) {
			runErr = fmt.Errorf("serve %s listener: %w", result.name, result.err)
		}
	case <-ctx.Done():
	}

	shutdownTimeout := application.shutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = time.Duration(config.DefaultShutdownTimeoutSecs) * time.Second
	}
	shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	shutdownErr := errors.Join(
		application.server.Shutdown(shutdownContext),
		application.adminServer.Shutdown(shutdownContext),
	)
	cancel()
	if shutdownErr != nil {
		_ = application.server.Close()
		_ = application.adminServer.Close()
	}

	for received < 2 {
		result := <-serveResults
		received++
		if result.err != nil && !errors.Is(result.err, http.ErrServerClosed) {
			runErr = errors.Join(runErr, fmt.Errorf("serve %s listener: %w", result.name, result.err))
		}
	}
	if shutdownErr != nil {
		runErr = errors.Join(runErr, fmt.Errorf("shutdown listeners: %w", shutdownErr))
	}
	return runErr
}

// startIntegrityVerification re-derives the payload behind every audit event in
// the background. EnableIntegrity has already proved the event chain itself, so
// the proxy serves while this runs: the pass walks the whole turn graph and its
// cost grows with conversation depth, which is not a bound worth holding the
// listeners closed for. A mismatch downgrades the store instead, surfacing as
// an unavailable database on the readiness endpoint.
func (application *App) startIntegrityVerification(ctx context.Context) {
	if application == nil || application.auditStore == nil || !application.auditStore.IntegrityEnabled() {
		return
	}
	store := application.auditStore
	logger := application.logger
	go func() {
		started := time.Now()
		logger.Info("audit integrity payload verification started")
		if err := store.VerifyIntegrityPayloads(ctx); err != nil {
			if store.IntegrityPayloadState() == "failed" {
				logger.Error("audit integrity payload verification failed",
					"duration_ms", time.Since(started).Milliseconds(),
					"error_category", "integrity_payload_mismatch")
				return
			}
			logger.Warn("audit integrity payload verification interrupted",
				"duration_ms", time.Since(started).Milliseconds(),
				"error_category", "integrity_verification_interrupted")
			return
		}
		logger.Info("audit integrity payload verification completed",
			"duration_ms", time.Since(started).Milliseconds())
	}()
}

func (application *App) startUserCatalog(ctx context.Context) func() {
	if application == nil || application.newAPIClient == nil {
		return func() {}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	workerContext, cancel := context.WithCancel(ctx)
	application.refreshUserCatalog(workerContext)

	done := make(chan struct{})
	interval := application.userRefreshInterval
	if interval <= 0 {
		interval = newAPIUserCatalogRefreshInterval
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-workerContext.Done():
				return
			case <-ticker.C:
				application.refreshUserCatalog(workerContext)
			}
		}
	}()

	var stopOnce sync.Once
	return func() {
		stopOnce.Do(func() {
			cancel()
			<-done
		})
	}
}

func (application *App) refreshUserCatalog(ctx context.Context) {
	if application == nil || application.newAPIClient == nil {
		return
	}
	// The billing conversion factor is refreshed independently so a failure of
	// either request never discards the other's last good value.
	if err := application.newAPIClient.RefreshStatus(ctx); err != nil {
		application.logger.Warn("NewAPI quota_per_unit refresh failed",
			"error_category", "newapi_status_refresh_failed",
		)
	}
	if err := application.newAPIClient.RefreshUsers(ctx); err != nil {
		application.logger.Warn("NewAPI user catalog refresh failed",
			"error_category", "newapi_user_catalog_refresh_failed",
		)
		return
	}
	application.logger.Info("NewAPI user catalog refreshed",
		"user_count", len(application.newAPIClient.Snapshot().Users),
	)
}

// Close releases the audit store for callers that assemble an App without
// entering Run, such as tests and embedding processes.
func (application *App) Close() error {
	if application == nil {
		return nil
	}
	return application.closeComponents()
}

func (application *App) closeComponents() error {
	application.closeOnce.Do(func() {
		if application.retention != nil {
			application.retention.Close()
		}
		if application.sessionRunner != nil {
			application.sessionRunner.Close()
		}
		if application.archive != nil {
			application.archive.Close()
		}
		if application.parserWorker != nil {
			application.parserWorker.Close()
			application.parserHealthy.Store(false)
		}
		if application.derivedBatcher != nil {
			application.derivedBatcher.Close()
		}
		if application.orgReports != nil {
			application.orgReports.WaitSnapshots()
		}
		if application.agentAccess != nil {
			application.agentAccess.Close()
		}
		if application.callerWorker != nil {
			application.callerWorker.Close()
			application.callerHealthy.Store(false)
		}
		if application.auditManager != nil {
			flushContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			application.auditManager.CloseGaps(flushContext)
			cancel()
		}
		if application.auditStore != nil {
			application.closeErr = application.auditStore.Close()
		}
		// After the store: its last writes may still read staged chunks and
		// release their files. Close writes and syncs what is still queued, so
		// the next start imports it, and stops the staging writer.
		if application.auditStager != nil {
			_ = application.auditStager.Close()
		}
	})
	return application.closeErr
}

func (application *App) readiness(context.Context) web.ReadyStatus {
	status := web.ReadyStatus{
		Status:        "healthy",
		Database:      "ok",
		EncryptionKey: "ok",
	}
	if application.parserWorker != nil {
		status.ParserQueue = application.parserWorker.QueueLength()
	}
	if application.derivedBatcher != nil {
		status.ParserQueue += application.derivedBatcher.Pending()
	}
	if application.callerWorker != nil {
		status.CallerQueue = application.callerWorker.QueueLength()
	}

	auditHealthy := application.auditSink != nil && application.auditSink.Healthy()
	if application.auditStore == nil || !application.auditStore.Healthy() {
		status.Database = "unavailable"
		auditHealthy = false
	}
	if application.cipher == nil {
		status.EncryptionKey = "unavailable"
		auditHealthy = false
	}
	if !auditHealthy {
		if application.mode == audit.ModeStrict {
			status.Status = "not_ready"
		} else {
			status.Status = "degraded"
		}
		return status
	}
	if application.parserWorker != nil && !application.parserHealthy.Load() {
		status.Status = "degraded"
	}
	if application.callerWorker != nil && !application.callerHealthy.Load() {
		status.Status = "degraded"
	}
	return status
}

func assembleDataPlane(configuration config.Config) (*url.URL, *url.URL, *routing.Matcher, *interceptor.Engine, error) {
	target, err := url.Parse(configuration.NewAPI.URL)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("parse newapi.url: %w", err)
	}
	var upstreamProxy *url.URL
	if configuration.NewAPI.ProxyURL != "" {
		upstreamProxy, err = url.Parse(configuration.NewAPI.ProxyURL)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("parse newapi.proxy_url: %w", err)
		}
	}
	matcher, err := routing.Compile(configuration.Routes)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	engine, err := interceptor.NewEngine(configuration.Interceptors, configuration.Routes)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return target, upstreamProxy, matcher, engine, nil
}

func assembleNewAPIClient(configuration config.NewAPIConfig, upstreamProxy *url.URL) (*newapi.Client, error) {
	if configuration.AccessToken == "" {
		return nil, nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if upstreamProxy != nil {
		proxyURL := *upstreamProxy
		transport.Proxy = http.ProxyURL(&proxyURL)
	}
	transport.ForceAttemptHTTP2 = true

	return newapi.NewClient(newapi.Config{
		BaseURL:     configuration.URL,
		AccessToken: configuration.AccessToken,
		UserID:      configuration.UserID,
		HTTPClient: &http.Client{
			Transport: transport,
			Timeout:   newAPIManagementTimeout,
		},
	})
}

// developerLoginOptions wires the second management identity. It stays disabled
// unless the audit key loaded, because without the fingerprinter a developer
// session could not be scoped to anything.
func developerLoginOptions(configuration config.Config, fingerprints *security.CredentialFingerprinter) web.DeveloperLogin {
	if !configuration.DeveloperLogin.Enabled || fingerprints == nil {
		return web.DeveloperLogin{}
	}
	return web.DeveloperLogin{
		Enabled:      true,
		NewAPIURL:    configuration.NewAPI.URL,
		HTTPClient:   &http.Client{Transport: developerLoginTransport(configuration.NewAPI), Timeout: newAPIManagementTimeout},
		Fingerprints: fingerprints,
		ValidateKey:  newapi.ValidateTokenKey,
	}
}

// developerLoginTransport mirrors the management client: never read proxy
// settings from the environment, honour only the explicitly configured proxy.
func developerLoginTransport(configuration config.NewAPIConfig) http.RoundTripper {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ForceAttemptHTTP2 = true
	if configuration.ProxyURL != "" {
		if proxyURL, err := url.Parse(configuration.ProxyURL); err == nil {
			transport.Proxy = http.ProxyURL(proxyURL)
		}
	}
	return transport
}

type auditRuntime struct {
	sink    audit.Sink
	manager *audit.Manager
	store   runtimeStore
	// stager is the local staging of the capture sessions; nil when the
	// audit is unavailable.
	stager       *staging.Stager
	cipher       security.Cipher
	fingerprints *security.CredentialFingerprinter
	// analysisFingerprints is nil when insights are disabled.
	analysisFingerprints *security.AnalysisFingerprinter
	// archiveKeys and eventSigner are nil when the archive is off.
	archiveKeys *security.ArchiveKeys
	eventSigner *security.IntegritySigner
}

func assembleAudit(ctx context.Context, configuration config.Config, logger *slog.Logger) auditRuntime {
	return assembleAuditWithStore(ctx, configuration, logger, openPostgres)
}

func assembleAuditWithStore(ctx context.Context, configuration config.Config, logger *slog.Logger, open storeOpener) auditRuntime {
	if ctx == nil {
		ctx = context.Background()
	}
	store, err := open(ctx, configuration.DatabaseURL, logger)
	if err != nil {
		logger.Warn("audit storage unavailable", "mode", configuration.Mode, "error_category", "db_unavailable")
		manager := audit.NewUnavailable(configuration.Mode, err, logger)
		return auditRuntime{sink: manager, manager: manager}
	}
	hasAudits, err := store.HasAudits(ctx)
	if err != nil {
		_ = store.Close()
		logger.Warn("audit storage unavailable", "mode", configuration.Mode, "error_category", "db_unavailable")
		manager := audit.NewUnavailable(configuration.Mode, err, logger)
		return auditRuntime{sink: manager, manager: manager}
	}
	// Guard 5 of 5.7 and P item 12: a key is created only while nothing it
	// would have to open exists, in the database or in the archive.
	manifests := archiveManifestsPresent(configuration)
	key, err := security.LoadOrCreateKey(configuration.KeyPath, !hasAudits && !manifests)
	if err != nil {
		_ = store.Close()
		attributes := []any{"mode", configuration.Mode, "error_category", "key_unavailable"}
		if manifests && !hasAudits {
			attributes = append(attributes, "reason", "archive_manifests_present")
		}
		logger.Warn("audit key unavailable", attributes...)
		manager := audit.NewUnavailable(configuration.Mode, err, logger)
		return auditRuntime{sink: manager, manager: manager}
	}
	defer clear(key)
	cipher, err := security.NewAESGCM(key)
	if err != nil {
		_ = store.Close()
		logger.Warn("audit cipher unavailable", "mode", configuration.Mode, "error_category", "key_unavailable")
		manager := audit.NewUnavailable(configuration.Mode, err, logger)
		return auditRuntime{sink: manager, manager: manager}
	}
	verificationStarted := time.Now()
	logger.Info("audit integrity chain verification started")
	if err := store.EnableIntegrity(ctx, key); err != nil {
		_ = store.Close()
		logger.Warn("audit integrity chain unavailable", "mode", configuration.Mode, "error_category", "integrity_unavailable")
		manager := audit.NewUnavailable(configuration.Mode, err, logger)
		return auditRuntime{sink: manager, manager: manager}
	}
	logger.Info("audit integrity chain verification completed", "duration_ms", time.Since(verificationStarted).Milliseconds())
	// Derived while the master key is still in scope, alongside the cipher and
	// the integrity signer, because the deferred clear wipes it on return.
	fingerprints, err := security.NewCredentialFingerprinter(key)
	if err != nil {
		_ = store.Close()
		logger.Warn("audit fingerprinter unavailable", "mode", configuration.Mode, "error_category", "key_unavailable")
		manager := audit.NewUnavailable(configuration.Mode, err, logger)
		return auditRuntime{sink: manager, manager: manager}
	}
	var analysisFingerprints *security.AnalysisFingerprinter
	if configuration.Insights.Enabled {
		analysisFingerprints, err = security.NewAnalysisFingerprinter(key)
		if err != nil {
			_ = store.Close()
			logger.Warn("audit fingerprinter unavailable", "mode", configuration.Mode, "error_category", "key_unavailable")
			manager := audit.NewUnavailable(configuration.Mode, err, logger)
			return auditRuntime{sink: manager, manager: manager}
		}
	}
	archive, eventSigner, err := archiveKeys(configuration, key)
	if err != nil {
		_ = store.Close()
		logger.Warn("audit archive keys unavailable", "mode", configuration.Mode, "error_category", "key_unavailable")
		manager := audit.NewUnavailable(configuration.Mode, err, logger)
		return auditRuntime{sink: manager, manager: manager}
	}
	// Local staging (design F.7): what a previous run staged is imported
	// before interrupted audits are recovered, so that recovery finalizes
	// them with those chunks. A directory that cannot be used is checked
	// first, before recovery, for the same reason a file the import cannot
	// read stops the start (stage 3 design R.3 item 2): recovering now would
	// finalize the interrupted audits without their staged chunks. Nothing is
	// recovered or finalized; the audits stay open until a start with a
	// usable directory imports their chunks. Without staging the session
	// would also drop content beyond the memory budget, and there is no other
	// write path: the audit is unavailable in both modes. Strict mode refuses
	// requests; available mode forwards them without an audit.
	stager, stagingErr := openStaging(configuration, cipher, logger)
	if stager == nil {
		_ = store.Close()
		logger.Warn("audit staging unavailable", "mode", configuration.Mode,
			"error_category", "staging_unavailable", "reason", staging.Reason(stagingErr))
		manager := audit.NewUnavailable(configuration.Mode, stagingErr, logger)
		return auditRuntime{sink: manager, manager: manager}
	}
	if _, err := stager.Import(ctx, store); err != nil {
		_ = stager.Close()
		_ = store.Close()
		logger.Warn("audit staging import failed", "mode", configuration.Mode, "error_category", "recovery_failed", "storage_error", storage.ErrorClass(err))
		manager := audit.NewUnavailable(configuration.Mode, err, logger)
		return auditRuntime{sink: manager, manager: manager}
	}
	closeStager := func() { _ = stager.Close() }
	recovered, recoveryErr := store.RecoverInterruptedAudits(ctx, time.Now().UnixNano())
	if recoveryErr != nil {
		closeStager()
		_ = store.Close()
		logger.Warn("interrupted audit recovery failed", "error_category", "recovery_failed")
		manager := audit.NewUnavailable(configuration.Mode, recoveryErr, logger)
		return auditRuntime{sink: manager, manager: manager}
	} else if recovered > 0 {
		logger.Info("interrupted audits recovered", "recovered_audits", recovered)
	}
	options := auditOptions(configuration.Audit)
	options.Stager = stager
	manager, err := audit.NewManagerWithOptions(store, cipher, fingerprints, configuration.Mode, logger, options)
	if err != nil {
		closeStager()
		_ = store.Close()
		reason := "invalid_audit_options"
		if errors.Is(err, audit.ErrUnifiedUnsupported) {
			reason = "unified_unsupported"
		}
		logger.Warn("audit manager unavailable", "mode", configuration.Mode, "error_category", "audit_unavailable", "reason", reason)
		unavailable := audit.NewUnavailable(configuration.Mode, err, logger)
		return auditRuntime{sink: unavailable, manager: unavailable}
	}
	return auditRuntime{
		sink: manager, manager: manager, store: store, cipher: cipher, stager: stager,
		fingerprints: fingerprints, analysisFingerprints: analysisFingerprints,
		archiveKeys: archive, eventSigner: eventSigner,
	}
}

// openStaging opens audit.staging.dir. A directory that is not configured,
// cannot be created, is not a directory, is not the process's own, is open to
// others or is not writable returns the error whose staging.Reason the caller
// logs (F.1).
func openStaging(configuration config.Config, cipher security.Cipher, logger *slog.Logger) (*staging.Stager, error) {
	section := configuration.Audit.Staging
	if section.Dir == "" {
		return nil, errors.New("audit.staging.dir is not configured")
	}
	return staging.Open(section.Dir, cipher, staging.Options{MaxBytes: section.MaxBytes, Logger: logger})
}

// auditOptions maps the audit section onto the capture manager's options.
func auditOptions(section config.AuditConfig) audit.Options {
	return audit.Options{
		CommitRetries: section.CommitRetries,
		StageBytes:    section.Memory.StageBytes,
		GlobalBytes:   section.Memory.GlobalBytes,
	}
}

type discardWriter struct{}

func (discardWriter) Write(data []byte) (int, error) {
	return len(data), nil
}
