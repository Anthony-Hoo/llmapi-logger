// Package deploycheck guards the deployment boundaries in the shipped
// deployment files: Nginx sends the whole data plane to audit-proxy without
// buffering, caching, retrying or trusting client forwarding headers; Compose
// publishes only Nginx to the outside and binds the admin port to loopback;
// the final image is distroless and runs as the nonroot user. The tests read
// the files as text or YAML and start nothing.
package deploycheck

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

const repoRoot = "../.."

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(data)
}

// nginxDirective is one Nginx directive with its arguments and, for block
// directives such as upstream, server and location, its children.
type nginxDirective struct {
	name     string
	args     []string
	children []nginxDirective
}

// parseNginx parses the small subset of Nginx syntax used by the shipped
// configuration: comments, quoted arguments, simple and block directives.
func parseNginx(t *testing.T, name, src string) []nginxDirective {
	t.Helper()
	var tokens []string
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == ';' || c == '{' || c == '}':
			tokens = append(tokens, string(c))
			i++
		case c == '"' || c == '\'':
			end := strings.IndexByte(src[i+1:], c)
			if end < 0 {
				t.Fatalf("%s: unterminated quoted string", name)
			}
			// Keep the quotes so that an empty argument stays visible.
			tokens = append(tokens, src[i:i+end+2])
			i += end + 2
		default:
			start := i
			for i < len(src) && !strings.ContainsRune(" \t\r\n;{}#", rune(src[i])) {
				i++
			}
			tokens = append(tokens, src[start:i])
		}
	}
	pos := 0
	var parse func(depth int) []nginxDirective
	parse = func(depth int) []nginxDirective {
		var out []nginxDirective
		for pos < len(tokens) {
			if tokens[pos] == "}" {
				if depth == 0 {
					t.Fatalf("%s: unexpected }", name)
				}
				pos++
				return out
			}
			d := nginxDirective{name: tokens[pos]}
			pos++
			for pos < len(tokens) && tokens[pos] != ";" && tokens[pos] != "{" && tokens[pos] != "}" {
				d.args = append(d.args, tokens[pos])
				pos++
			}
			if pos >= len(tokens) || tokens[pos] == "}" {
				t.Fatalf("%s: directive %q is not terminated", name, d.name)
			}
			if tokens[pos] == "{" {
				pos++
				d.children = parse(depth + 1)
			} else {
				pos++
			}
			out = append(out, d)
		}
		if depth != 0 {
			t.Fatalf("%s: missing }", name)
		}
		return out
	}
	return parse(0)
}

// collect returns every directive with the given name at any depth.
func collect(ds []nginxDirective, name string) []nginxDirective {
	var out []nginxDirective
	for _, d := range ds {
		if d.name == name {
			out = append(out, d)
		}
		out = append(out, collect(d.children, name)...)
	}
	return out
}

func TestNginxSendsWholeDataPlaneToAuditProxy(t *testing.T) {
	const file = "configs/nginx/llmapi-logger.conf"
	conf := parseNginx(t, file, readRepoFile(t, file))

	upstreams := collect(conf, "upstream")
	if len(upstreams) != 1 || len(upstreams[0].args) != 1 || upstreams[0].args[0] != "audit_proxy_backend" {
		t.Fatalf("%s: want exactly one upstream named audit_proxy_backend, found %d; the data plane must have a single path through audit-proxy, so do not add other upstreams.", file, len(upstreams))
	}
	servers := collect(upstreams[0].children, "server")
	if len(servers) != 1 || len(servers[0].args) == 0 || servers[0].args[0] != "audit-proxy:8080" {
		t.Errorf("%s: upstream audit_proxy_backend must contain exactly one server, audit-proxy:8080; Nginx must never send data-plane traffic straight to NewAPI or another backend.", file)
	}

	locations := collect(conf, "location")
	if len(locations) != 1 || len(locations[0].args) != 1 || locations[0].args[0] != "/" {
		t.Fatalf("%s: want exactly one location, \"location /\", found %d; route decisions belong to audit-proxy's dispatcher, so do not add per-path Nginx locations (new API paths need no Nginx change).", file, len(locations))
	}
	passes := collect(conf, "proxy_pass")
	if len(passes) != 1 || len(passes[0].args) != 1 || passes[0].args[0] != "http://audit_proxy_backend" {
		t.Errorf("%s: want exactly one proxy_pass http://audit_proxy_backend with no URI suffix, so the original path and query reach audit-proxy unchanged.", file)
	}
}

func TestNginxProxyCommonDoesNotBufferRetryOrTrustForwarding(t *testing.T) {
	const file = "configs/nginx/proxy-common.inc"
	conf := parseNginx(t, file, readRepoFile(t, file))

	have := map[string]bool{}
	for _, d := range conf {
		have[d.name+" "+strings.Join(d.args, " ")] = true
	}
	required := []struct{ directive, why string }{
		{"proxy_request_buffering off", "request bodies must stream to audit-proxy without Nginx buffering"},
		{"proxy_buffering off", "responses, including streams, must reach the client without Nginx buffering"},
		{"proxy_cache off", "data-plane responses must never be cached"},
		{"gzip off", "Nginx must not transform data-plane responses"},
		{"proxy_next_upstream off", "a failed request must not be retried, which would duplicate upstream calls and audit records"},
		{"proxy_set_header X-Forwarded-For $remote_addr", "the client address must be set by this edge, not appended to a client-supplied value"},
		{`proxy_set_header Forwarded ""`, "a client-supplied Forwarded header must be cleared"},
	}
	for _, r := range required {
		if !have[r.directive] {
			t.Errorf("%s: missing top-level %q: %s. Restore the directive.", file, r.directive, r.why)
		}
	}
}

type composeService struct {
	Ports       []any    `yaml:"ports"`
	Volumes     []any    `yaml:"volumes"`
	ReadOnly    bool     `yaml:"read_only"`
	SecurityOpt []string `yaml:"security_opt"`
}

func loadCompose(t *testing.T) map[string]composeService {
	t.Helper()
	var doc struct {
		Services map[string]composeService `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(readRepoFile(t, "compose.yaml")), &doc); err != nil {
		t.Fatalf("parse compose.yaml: %v", err)
	}
	for _, name := range []string{"nginx", "audit-proxy"} {
		if _, ok := doc.Services[name]; !ok {
			t.Fatalf("compose.yaml: service %q is missing", name)
		}
	}
	return doc.Services
}

func TestComposePublishesOnlyNginxAndLoopbackAdmin(t *testing.T) {
	services := loadCompose(t)

	if p := services["nginx"].Ports; len(p) != 1 || p[0] != "80:80" {
		t.Errorf("compose.yaml: nginx ports = %v, want exactly [\"80:80\"]; Nginx is the only public entry point, so change its published port deliberately and update this test with the deployment docs.", p)
	}
	for _, p := range services["audit-proxy"].Ports {
		s, ok := p.(string)
		if !ok || !strings.HasPrefix(s, "127.0.0.1:") {
			t.Errorf("compose.yaml: audit-proxy publishes %v; every audit-proxy port must be bound to 127.0.0.1 so the admin side stays on loopback and the data plane only arrives through Nginx.", p)
		}
	}
	for name, svc := range services {
		if name == "nginx" || name == "audit-proxy" {
			continue
		}
		if svc.Ports != nil {
			t.Errorf("compose.yaml: service %q publishes ports %v; only Nginx may publish ports (use expose for the internal network), otherwise clients can bypass the audit proxy.", name, svc.Ports)
		}
	}
}

func TestComposeHardensAuditProxyContainer(t *testing.T) {
	ap := loadCompose(t)["audit-proxy"]

	if !ap.ReadOnly {
		t.Errorf("compose.yaml: audit-proxy must keep read_only: true; write only to its declared volumes and the /tmp tmpfs.")
	}
	hasNoNewPrivs := false
	for _, o := range ap.SecurityOpt {
		if o == "no-new-privileges:true" {
			hasNoNewPrivs = true
		}
	}
	if !hasNoNewPrivs {
		t.Errorf("compose.yaml: audit-proxy security_opt must include no-new-privileges:true.")
	}

	sources := map[string]string{} // container path -> volume source
	for _, v := range ap.Volumes {
		var source, target string
		switch v := v.(type) {
		case string:
			parts := strings.Split(v, ":")
			if len(parts) >= 2 {
				source, target = parts[0], parts[1]
			}
		case map[string]any:
			source, _ = v["source"].(string)
			target, _ = v["target"].(string)
		}
		sources[target] = source
	}
	seen := map[string]string{}
	for _, target := range []string{"/data", "/staging", "/archive"} {
		source, ok := sources[target]
		if !ok || source == "" {
			t.Errorf("compose.yaml: audit-proxy has no volume mounted at %s; the key directory, body staging and cold archive each need their own volume.", target)
			continue
		}
		if other, dup := seen[source]; dup {
			t.Errorf("compose.yaml: audit-proxy mounts %q at both %s and %s; the key directory (/data), body staging (/staging) and cold archive (/archive) must use separate volumes.", source, other, target)
		}
		seen[source] = target
	}
}

// dockerInstructions returns the Dockerfile instructions with line
// continuations joined and comments removed.
func dockerInstructions(src string) []string {
	var out []string
	var cur strings.Builder
	for _, line := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") || (trimmed == "" && cur.Len() == 0) {
			continue
		}
		if strings.HasSuffix(trimmed, "\\") {
			cur.WriteString(strings.TrimSuffix(trimmed, "\\"))
			cur.WriteString(" ")
			continue
		}
		cur.WriteString(trimmed)
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	return out
}

func TestDockerfileFinalStageIsDistrolessNonroot(t *testing.T) {
	instructions := dockerInstructions(readRepoFile(t, "Dockerfile"))

	last := -1
	for i, ins := range instructions {
		if strings.EqualFold(strings.Fields(ins)[0], "FROM") {
			last = i
		}
	}
	if last < 0 {
		t.Fatal("Dockerfile: no FROM instruction found")
	}
	from := strings.Fields(instructions[last])
	if len(from) < 2 || !strings.HasPrefix(from[1], "gcr.io/distroless/") || !strings.HasSuffix(from[1], ":nonroot") {
		t.Errorf("Dockerfile: final stage is %q; the runtime image must be a gcr.io/distroless/...:nonroot base, with build steps kept in earlier stages.", instructions[last])
	}

	var users []string
	for _, ins := range instructions[last+1:] {
		fields := strings.Fields(ins)
		switch strings.ToUpper(fields[0]) {
		case "RUN", "ADD":
			t.Errorf("Dockerfile: final stage contains %q; do not run commands or ADD files in the runtime image, build in an earlier stage and COPY --from it.", ins)
		case "COPY":
			hasFrom := false
			for _, f := range fields[1:] {
				if strings.HasPrefix(f, "--from=") {
					hasFrom = true
				}
			}
			if !hasFrom {
				t.Errorf("Dockerfile: final stage contains %q; the runtime image may only COPY --from an earlier build stage, never from the build context.", ins)
			}
		case "USER":
			users = append(users, strings.Join(fields[1:], " "))
		}
	}
	if len(users) != 1 || users[0] != "65532:65532" {
		t.Errorf("Dockerfile: final stage USER instructions = %v, want exactly one USER 65532:65532 so the proxy runs as the distroless nonroot user.", users)
	}
}
