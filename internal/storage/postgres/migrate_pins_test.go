package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// releasedMigrationPins holds the SHA-256 of every migration file, taken over
// the file with CRLF normalised to LF: .gitattributes does not pin *.sql, so a
// Windows checkout with core.autocrlf embeds CRLF while CI embeds LF, and both
// must hash the same.
//
// A migration that has shipped in a release has already run on production
// databases and is recorded in their schema_migrations table. migrate() never
// runs it again, so an edit reaches only fresh installs: old and new
// databases of the same schema version silently diverge. Schema changes
// therefore always go into a new numbered migration.
var releasedMigrationPins = map[string]string{
	"001_init.sql":                              "30c272b99cf2ee159a43b36e9a3708d532af6cfd092d99b656c93181977ce580",
	"002_org_reports.sql":                       "f562a58af7e34690f40e4eabb6680bcb9c5a4f46d35200c6d4b3e6fa8023bcb2",
	"003_session_analysis.sql":                  "8ec327c9fc3eb5cf4c275e978584ce2bbabc6a23ebaf248651051a5484522e6c",
	"004_agent_access.sql":                      "95aa480a9526408df5a068f9ffd4d3828f75af1334d2df11addf95d0beaf58d8",
	"005_drop_content_objects_semantic_idx.sql": "6141092820626afa489f5fe8c08ee08776377f4af803adbdd5e6d81ac09e4c67",
	"006_turns_created_idx.sql":                 "4fb0b104f6fea0726e7ae1dc7143aa0e8938b3b4e05b3d32554efb8b29ab7d60",
	"007_header_block.sql":                      "8f5eb26d534c28287e2359830b9eb74f0d296218fbb5b7aa577b47962c4a2fa2",
	"008_archive_catalog.sql":                   "484c41ef88ec16522d7de7e3fcc46e2fba9240efb75c9d56a27fba791ad30e25",
	"009_storage_v3.sql":                        "83be44a037a2b743cf7ccaac5c420678d3646fd40c5a1e69c20c7ec057e5509e",
}

// notValidExemptions lists the released constraint clauses that lack NOT
// VALID, keyed by file and the clause with whitespace collapsed. Each needs a
// reason why the full validation scan is harmless.
var notValidExemptions = map[string]string{
	"001_init.sql: ALTER TABLE audit_analysis ADD COLUMN detail_root BYTEA REFERENCES analysis_detail_objects(hash) CHECK (detail_root IS NULL OR length(detail_root) = 32)":   "001 is the baseline, run only on a database with no schema version, and creates audit_analysis itself, so the table is empty",
	"007_header_block.sql: ALTER TABLE runtime_settings ADD CONSTRAINT runtime_settings_section_check CHECK (section IN ('session_analysis', 'org_reports', 'audit_capture'))": "runtime_settings holds one row per settings section, so validating it scans a handful of rows",
}

var migrationNamePattern = regexp.MustCompile(`^(\d{3})_[a-z0-9_]+\.sql$`)

func readMigrationsLF(t *testing.T) map[string][]byte {
	t.Helper()
	entries, err := fs.ReadDir(migrationFiles, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	files := make(map[string][]byte, len(entries))
	for _, entry := range entries {
		body, err := migrationFiles.ReadFile("migrations/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		files[entry.Name()] = bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
	}
	return files
}

// Every migration file is pinned, and no pinned migration changed, was
// renamed or was removed.
func TestReleasedMigrationsAreUnchanged(t *testing.T) {
	files := readMigrationsLF(t)
	for _, name := range sortedKeys(files) {
		sum := sha256.Sum256(files[name])
		got := hex.EncodeToString(sum[:])
		want, pinned := releasedMigrationPins[name]
		switch {
		case !pinned:
			t.Errorf("migration %s has no pin: add %q: %q to releasedMigrationPins in migrate_pins_test.go so it cannot change once released.", name, name, got)
		case got != want:
			t.Errorf("released migration %s changed (sha256 %s, pinned %s): released migrations are never edited, because databases that already ran it will not run it again; revert the edit and put the change in a new numbered migration. Only if this file has never been in a tagged release may you update its pin.", name, got, want)
		}
	}
	for _, name := range sortedKeys(releasedMigrationPins) {
		if _, ok := files[name]; !ok {
			t.Errorf("released migration %s is missing: released migrations are never removed or renamed, because existing databases record its version; restore the file.", name)
		}
	}
}

// latestSchemaVersion equals the highest migration number, and every
// migration after the 001 baseline is listed in derivedMigrations with its own
// number.
//
// migrate() applies only the files listed in derivedMigrations, and
// requireSupportedSchema refuses a database whose newest applied version is
// above latestSchemaVersion. A file missing from the list never runs; a
// constant left below the newest migration makes the binary refuse the
// database it just migrated on its next start; a constant above it lets an
// older binary claim a schema it does not know.
func TestLatestSchemaVersionMatchesMigrations(t *testing.T) {
	files := readMigrationsLF(t)
	highest := 0
	numbers := map[int]string{}
	for _, name := range sortedKeys(files) {
		match := migrationNamePattern.FindStringSubmatch(name)
		if match == nil {
			t.Errorf("migration file %s does not match NNN_name.sql: name it with a three-digit version and a lower-case snake_case suffix.", name)
			continue
		}
		number, _ := strconv.Atoi(match[1])
		if previous, ok := numbers[number]; ok {
			t.Errorf("migrations %s and %s share version %d: give the newer one the next unused number.", previous, name, number)
		}
		numbers[number] = name
		highest = max(highest, number)
	}
	if latestSchemaVersion != highest {
		t.Errorf("latestSchemaVersion is %d but the highest migration is %03d: set latestSchemaVersion in migrate.go to %d whenever a migration is added.", latestSchemaVersion, highest, highest)
	}
	listed := map[int]string{}
	for _, migration := range derivedMigrations {
		listed[migration.version] = migration.file
		name := strings.TrimPrefix(migration.file, "migrations/")
		match := migrationNamePattern.FindStringSubmatch(name)
		if _, ok := files[name]; !ok || match == nil || match[1] != fmt.Sprintf("%03d", migration.version) {
			t.Errorf("derivedMigrations lists version %d as %s, which is not an embedded migration of that number: point it at migrations/%03d_*.sql.", migration.version, migration.file, migration.version)
		}
	}
	for number, name := range numbers {
		if number == 1 {
			continue
		}
		if _, ok := listed[number]; !ok {
			t.Errorf("migration %s is not in derivedMigrations, so migrate() never applies it: add {%d, %q} to derivedMigrations in migrate.go.", name, number, "migrations/"+name)
		}
	}
}

// Every CHECK or foreign key that a migration adds to a table through ALTER
// TABLE is added NOT VALID.
//
// Without NOT VALID PostgreSQL validates the constraint against every existing
// row while it holds ACCESS EXCLUSIVE on the table, inside the startup
// migration transaction. On a large audit table that is a full scan with all
// reads and writes blocked, and the connection's lock_timeout can fail the
// whole start. NOT VALID still enforces the constraint on every row written or
// updated afterwards. A CHECK or REFERENCES written inline on ADD COLUMN is
// validated the same way and cannot take NOT VALID, so it is added as a
// separate constraint instead.
func TestMigrationConstraintsOnExistingTablesAreNotValid(t *testing.T) {
	files := readMigrationsLF(t)
	used := map[string]bool{}
	for _, name := range sortedKeys(files) {
		for _, clause := range constraintClausesWithoutNotValid(string(files[name])) {
			key := name + ": " + clause
			if _, ok := notValidExemptions[key]; ok {
				used[key] = true
				continue
			}
			t.Errorf("%s: %q adds a CHECK or foreign key to a table without NOT VALID, which scans every existing row under an exclusive lock at startup: end the ADD CONSTRAINT clause with NOT VALID (for an inline constraint on ADD COLUMN, add the column bare and the constraint in its own ADD CONSTRAINT ... NOT VALID).", name, clause)
		}
	}
	for _, key := range sortedKeys(notValidExemptions) {
		if !used[key] {
			t.Errorf("notValidExemptions entry %q matches no clause: remove it.", key)
		}
	}
}

func TestConstraintClausesWithoutNotValid(t *testing.T) {
	for _, test := range []struct {
		sql  string
		want []string
	}{
		{"ALTER TABLE a ADD CONSTRAINT c CHECK (x IN (1, 2)) NOT VALID;", nil},
		{"ALTER TABLE a ADD CONSTRAINT c CHECK (x IN (1, 2));", []string{"ALTER TABLE a ADD CONSTRAINT c CHECK (x IN (1, 2))"}},
		{"ALTER TABLE a\n    ADD CONSTRAINT c CHECK (x <> '') NOT VALID,\n    ADD CONSTRAINT d CHECK (y <> '');", []string{"ADD CONSTRAINT d CHECK (y <> '')"}},
		{"alter table a add constraint f foreign key (b) references t(b);", []string{"alter table a add constraint f foreign key (b) references t(b)"}},
		{"ALTER TABLE a ADD COLUMN b BIGINT CHECK (b > 0);", []string{"ALTER TABLE a ADD COLUMN b BIGINT CHECK (b > 0)"}},
		{"ALTER TABLE a ADD COLUMN b TEXT REFERENCES t(b);", []string{"ALTER TABLE a ADD COLUMN b TEXT REFERENCES t(b)"}},
		{"-- a CHECK here is NOT VALID prose\nALTER TABLE a ADD COLUMN b BIGINT NOT NULL DEFAULT 1;", nil},
		{"ALTER TABLE a DROP CONSTRAINT IF EXISTS c;\nCREATE TABLE t (x BIGINT CHECK (x > 0), y TEXT REFERENCES a(y));", nil},
		{"ALTER TABLE a ADD CONSTRAINT u UNIQUE (b);", nil},
		{"/* why */ ALTER TABLE a ADD CONSTRAINT c CHECK (x > 0);", []string{"ALTER TABLE a ADD CONSTRAINT c CHECK (x > 0)"}},
		{"/* outer /* nested */ still a comment; */\nALTER TABLE a /* inline */ ADD CONSTRAINT c CHECK (x > 0);", []string{"ALTER TABLE a ADD CONSTRAINT c CHECK (x > 0)"}},
		{"/* ALTER TABLE a ADD CONSTRAINT c CHECK (x > 0); */\nSELECT 1;", nil},
		{"ALTER TABLE a ADD CONSTRAINT c CHECK (x <> '/* not a comment') NOT VALID;", nil},
		{"ALTER TABLE a ADD CONSTRAINT c CHECK (x <> '--') /* NOT VALID */;", []string{"ALTER TABLE a ADD CONSTRAINT c CHECK (x <> '--')"}},
		{"DO $$ BEGIN ALTER TABLE a ADD CONSTRAINT c CHECK (x > 0); END $$;", []string{"DO $$ BEGIN ALTER TABLE a ADD CONSTRAINT c CHECK (x > 0)"}},
		{"ALTER TABLE a ADD COLUMN review_status TEXT DEFAULT 'check';", nil},
		{"ALTER TABLE a ADD COLUMN note TEXT DEFAULT 'foreign key, references';", nil},
		{`ALTER TABLE a ADD COLUMN "check" TEXT;`, nil},
		{"ALTER TABLE a ADD CONSTRAINT c CHECK (b <> 'NOT VALID');", []string{"ALTER TABLE a ADD CONSTRAINT c CHECK (b <> 'NOT VALID')"}},
		{"COMMENT ON TABLE a IS 'alter table a add check later';", nil},
		{"ALTER TABLE a ADD CONSTRAINT c CHECK (NOT valid);", []string{"ALTER TABLE a ADD CONSTRAINT c CHECK (NOT valid)"}},
		{"ALTER TABLE a ADD CONSTRAINT c CHECK ((NOT valid) OR x > 0) NOT VALID;", nil},
		{"ALTER TABLE a ADD COLUMN ready BOOLEAN DEFAULT (status IN ('check', 'references'));", nil},
		{"ALTER TABLE a ADD CONSTRAINT f FOREIGN KEY (b) REFERENCES t (b) NOT VALID, ADD CONSTRAINT g FOREIGN KEY (c) REFERENCES t (c);", []string{"ADD CONSTRAINT g FOREIGN KEY (c) REFERENCES t (c)"}},
	} {
		got := constraintClausesWithoutNotValid(test.sql)
		if strings.Join(got, "\n") != strings.Join(test.want, "\n") {
			t.Errorf("constraintClausesWithoutNotValid(%q) = %q, want %q", test.sql, got, test.want)
		}
	}
}

var (
	alterTablePattern     = regexp.MustCompile(`(?i)\bALTER\s+TABLE\b`)
	addClausePattern      = regexp.MustCompile(`(?i)\bADD\b`)
	constraintKindPattern = regexp.MustCompile(`(?i)\bCHECK\b|\bFOREIGN\s+KEY\b|\bREFERENCES\b`)
	notValidPattern       = regexp.MustCompile(`(?i)\bNOT\s+VALID\b`)
	whitespaceRunPattern  = regexp.MustCompile(`\s+`)
)

// stripSQLComments replaces -- line comments and /* */ block comments (which
// nest in PostgreSQL) with a space, leaving single-quoted literals alone.
func stripSQLComments(sql string) string {
	var out strings.Builder
	for index := 0; index < len(sql); {
		switch rest := sql[index:]; {
		case rest[0] == '\'':
			end := strings.IndexByte(rest[1:], '\'')
			if end < 0 {
				out.WriteString(rest)
				return out.String()
			}
			out.WriteString(rest[:end+2])
			index += end + 2
		case strings.HasPrefix(rest, "--"):
			end := strings.IndexByte(rest, '\n')
			if end < 0 {
				end = len(rest)
			}
			out.WriteByte(' ')
			index += end
		case strings.HasPrefix(rest, "/*"):
			depth := 0
			for index < len(sql) {
				switch {
				case strings.HasPrefix(sql[index:], "/*"):
					depth++
					index += 2
				case strings.HasPrefix(sql[index:], "*/"):
					depth--
					index += 2
				default:
					index++
				}
				if depth == 0 {
					break
				}
			}
			out.WriteByte(' ')
		default:
			out.WriteByte(rest[0])
			index++
		}
	}
	return out.String()
}

// constraintClausesWithoutNotValid returns, with whitespace collapsed, each
// ADD clause of an ALTER TABLE statement in sql that adds a CHECK or a foreign
// key without NOT VALID. Comments are dropped first. Statements split on
// semicolons and clauses on commas, both outside parentheses and string
// literals. ALTER TABLE may stand anywhere in a statement, so one inside a DO
// block is checked too.
func constraintClausesWithoutNotValid(sql string) []string {
	var found []string
	for _, statement := range splitTopLevel(stripSQLComments(sql), ';') {
		statement = strings.TrimSpace(statement)
		if !alterTablePattern.MatchString(maskSQLQuoted(statement)) {
			continue
		}
		for _, clause := range splitTopLevel(statement, ',') {
			// Keywords count only outside quotes and parentheses: DEFAULT
			// 'check' adds no constraint, and neither CHECK (x <> 'NOT VALID')
			// nor CHECK (NOT valid) carries the NOT VALID modifier.
			syntax := maskSQLParenthesized(maskSQLQuoted(clause))
			if addClausePattern.MatchString(syntax) && constraintKindPattern.MatchString(syntax) && !notValidPattern.MatchString(syntax) {
				found = append(found, strings.TrimSpace(whitespaceRunPattern.ReplaceAllString(clause, " ")))
			}
		}
	}
	return found
}

// maskSQLParenthesized replaces everything inside parentheses with
// underscores, keeping the outermost parentheses and the length. Its input has
// been through maskSQLQuoted, so a parenthesis inside a literal is gone.
func maskSQLParenthesized(sql string) string {
	masked := []byte(sql)
	depth := 0
	for index, character := range masked {
		switch {
		case character == '(':
			if depth > 0 {
				masked[index] = '_'
			}
			depth++
		case character == ')':
			if depth--; depth > 0 {
				masked[index] = '_'
			}
		case depth > 0:
			masked[index] = '_'
		}
	}
	return string(masked)
}

// maskSQLQuoted replaces the content of every single-quoted literal and
// double-quoted identifier with underscores, keeping the quotes and the length.
func maskSQLQuoted(sql string) string {
	masked := []byte(sql)
	var quote byte
	for index, character := range masked {
		switch {
		case quote == 0 && (character == '\'' || character == '"'):
			quote = character
		case character == quote:
			quote = 0
		case quote != 0:
			masked[index] = '_'
		}
	}
	return string(masked)
}

func splitTopLevel(text string, separator byte) []string {
	var parts []string
	depth, quoted, start := 0, false, 0
	for index := 0; index < len(text); index++ {
		switch character := text[index]; {
		case character == '\'':
			quoted = !quoted
		case quoted:
		case character == '(':
			depth++
		case character == ')':
			depth--
		case character == separator && depth == 0:
			parts = append(parts, text[start:index])
			start = index + 1
		}
	}
	return append(parts, text[start:])
}
