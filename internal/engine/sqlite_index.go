package engine

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	_ "modernc.org/sqlite"
)

const (
	sqliteSchemaVersion        = 1
	sqliteDefinitionBatchSize  = 2000
	sqliteSuggestCandidateScan = 4000
)

type sqliteIndexStats struct {
	BuiltAt          time.Time
	SourceRoots      []string
	CandidateFiles   int
	OIDFiles         int
	ParsedDefs       int
	ResolvedDefs     int
	UniqueEntries    int
	UnresolvedSample []string
}

type sqliteEntryRecord struct {
	ID              int64
	Entry           entry
	NameText        string
	ModuleText      string
	DescriptionText string
	PathText        string
	SearchText      string
}

type sqliteSuggestion struct {
	Record sqliteEntryRecord
	Score  int
	Reason string
}

type entryBuilder struct {
	oid         string
	name        string
	kind        string
	module      string
	description string
	paths       []string
	pathSet     map[string]struct{}
}

func buildSQLiteIndex(indexPath string, roots []string, reporter *progressReporter) (sqliteIndexStats, error) {
	reporter.Printf("initializing SQLite index")

	dbPath, db, err := createSQLiteIndex(indexPath)
	if err != nil {
		return sqliteIndexStats{}, err
	}

	keepDB := false
	defer func() {
		db.Close()
		if !keepDB {
			_ = os.Remove(dbPath)
		}
	}()

	reporter.Printf("scanning source roots for MIB and .oid files")
	candidates, oidFiles, err := collectCandidateFiles(roots)
	if err != nil {
		return sqliteIndexStats{}, err
	}
	reporter.Printf("scan complete: %d MIB candidates, %d supplemental .oid files", len(candidates), len(oidFiles))

	reporter.Printf("loading seeded and supplemental OID mappings")
	if err := insertSeedOIDs(db, seededOIDs); err != nil {
		return sqliteIndexStats{}, err
	}
	seedMap, err := parseSupplementalOIDFiles(oidFiles)
	if err != nil {
		return sqliteIndexStats{}, err
	}
	if err := insertSeedOIDs(db, seedMap); err != nil {
		return sqliteIndexStats{}, err
	}
	reporter.Printf("loaded %d supplemental OID mappings", len(seedMap))

	reporter.Printf("parsing MIB definitions into SQLite")
	parsedDefs, err := parseMIBFilesToSQLite(db, candidates, reporter)
	if err != nil {
		return sqliteIndexStats{}, err
	}
	reporter.Printf("parse complete: %d raw definitions", parsedDefs)

	reporter.Printf("resolving OIDs in SQLite")
	resolvedDefs, unresolvedSample, err := resolveDefinitionsInSQLite(db, reporter)
	if err != nil {
		return sqliteIndexStats{}, err
	}

	reporter.Printf("merging resolved definitions into entries")
	uniqueEntries, err := materializeEntriesInSQLite(db, reporter)
	if err != nil {
		return sqliteIndexStats{}, err
	}

	stats := sqliteIndexStats{
		BuiltAt:          time.Now().UTC(),
		SourceRoots:      append([]string(nil), roots...),
		CandidateFiles:   len(candidates),
		OIDFiles:         len(oidFiles),
		ParsedDefs:       parsedDefs,
		ResolvedDefs:     resolvedDefs,
		UniqueEntries:    uniqueEntries,
		UnresolvedSample: unresolvedSample,
	}
	if err := writeSQLiteStats(db, stats); err != nil {
		return sqliteIndexStats{}, err
	}

	if _, err := db.Exec(`ANALYZE`); err != nil {
		return sqliteIndexStats{}, err
	}
	if err := closeAndSwapSQLiteIndex(db, dbPath, mustAbs(indexPath)); err != nil {
		return sqliteIndexStats{}, err
	}
	keepDB = true
	return stats, nil
}

func runOIDSQLite(indexPath string, query string) error {
	db, err := openSQLiteIndex(indexPath)
	if err != nil {
		return err
	}
	defer db.Close()

	matches, err := loadEntriesByOID(db, query)
	if err != nil {
		return err
	}
	if len(matches) > 0 {
		fmt.Printf("exact match for %s\n", query)
		for _, item := range matches {
			printEntry(item, "")
		}
		return nil
	}

	segments := strings.Split(query, ".")
	for i := len(segments) - 1; i >= 1; i-- {
		prefix := strings.Join(segments[:i], ".")
		matches, err = loadEntriesByOID(db, prefix)
		if err != nil {
			return err
		}
		if len(matches) == 0 {
			continue
		}

		suffix := strings.Join(segments[i:], ".")
		fmt.Printf("closest definition for %s\n", query)
		fmt.Printf("matched prefix: %s\n", prefix)
		fmt.Printf("instance suffix: %s\n", suffix)
		for _, item := range matches {
			printEntry(item, suffix)
		}
		return nil
	}

	return fmt.Errorf("no matching OID definition found for %s", query)
}

func runSuggestSQLite(indexPath string, query string, limit int) ([]oidSuggestion, error) {
	db, err := openSQLiteIndex(indexPath)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	rawTokens, expandedTokens, phrase := expandQuery(query)
	matchExpr := buildFTSMatchExpression(rawTokens, expandedTokens)
	if matchExpr == "" {
		return nil, nil
	}

	candidates, err := loadSuggestCandidates(db, matchExpr)
	if err != nil {
		return nil, err
	}
	scored := make([]sqliteSuggestion, 0, len(candidates))
	for _, candidate := range candidates {
		score, reason := scoreNormalizedEntry(
			candidate.NameText,
			candidate.ModuleText,
			candidate.PathText,
			candidate.DescriptionText,
			candidate.SearchText,
			candidate.Entry.Kind,
			rawTokens,
			expandedTokens,
			phrase,
		)
		if score <= 0 {
			continue
		}
		scored = append(scored, sqliteSuggestion{
			Record: candidate,
			Score:  score,
			Reason: reason,
		})
	}

	sort.Slice(scored, func(i, j int) bool {
		if scored[i].Score != scored[j].Score {
			return scored[i].Score > scored[j].Score
		}
		return compareOID(scored[i].Record.Entry.OID, scored[j].Record.Entry.OID) < 0
	})

	if limit > 0 && len(scored) > limit {
		scored = scored[:limit]
	}

	if len(scored) == 0 {
		return nil, nil
	}

	selected := make([]sqliteEntryRecord, 0, len(scored))
	for _, item := range scored {
		selected = append(selected, item.Record)
	}
	if err := hydrateEntryPaths(db, selected); err != nil {
		return nil, err
	}

	results := make([]oidSuggestion, 0, len(scored))
	for i, item := range scored {
		results = append(results, oidSuggestion{
			Entry:  selected[i].Entry,
			Score:  item.Score,
			Reason: item.Reason,
		})
	}
	return results, nil
}

func readSQLiteStats(indexPath string) (sqliteIndexStats, error) {
	db, err := openSQLiteIndex(indexPath)
	if err != nil {
		return sqliteIndexStats{}, err
	}
	defer db.Close()

	return loadSQLiteStats(db)
}

func createSQLiteIndex(indexPath string) (string, *sql.DB, error) {
	abs := mustAbs(indexPath)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return "", nil, err
	}

	tmpPath := abs + ".tmp"
	if err := os.RemoveAll(tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", nil, err
	}

	db, err := sql.Open("sqlite", tmpPath)
	if err != nil {
		return "", nil, err
	}
	db.SetMaxOpenConns(1)

	for _, stmt := range []string{
		`PRAGMA foreign_keys = ON`,
		`PRAGMA journal_mode = DELETE`,
		`PRAGMA synchronous = OFF`,
		`PRAGMA temp_store = MEMORY`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			db.Close()
			return "", nil, err
		}
	}

	if err := initSQLiteSchema(db); err != nil {
		db.Close()
		return "", nil, err
	}
	return tmpPath, db, nil
}

func openSQLiteIndex(indexPath string) (*sql.DB, error) {
	abs := mustAbs(indexPath)
	if _, err := os.Stat(abs); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("index not found: %s; run `go run . build` first", abs)
		}
		return nil, err
	}

	db, err := sql.Open("sqlite", abs)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func closeAndSwapSQLiteIndex(db *sql.DB, tempPath string, finalPath string) error {
	if err := db.Close(); err != nil {
		return err
	}
	if err := os.RemoveAll(finalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(tempPath, finalPath)
}

func initSQLiteSchema(db *sql.DB) error {
	statements := []string{
		`CREATE TABLE metadata (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`CREATE TABLE source_roots (
			root TEXT PRIMARY KEY
		)`,
		`CREATE TABLE unresolved_sample (
			seq INTEGER PRIMARY KEY,
			sample TEXT NOT NULL
		)`,
		`CREATE TABLE seed_oids (
			name TEXT PRIMARY KEY,
			oid TEXT NOT NULL
		)`,
		`CREATE TABLE known_oids (
			name TEXT PRIMARY KEY,
			oid TEXT NOT NULL
		)`,
		`CREATE TABLE raw_definitions (
			id INTEGER PRIMARY KEY,
			name TEXT NOT NULL,
			kind TEXT NOT NULL,
			module TEXT NOT NULL,
			description TEXT NOT NULL,
			file_path TEXT NOT NULL,
			assign_expr TEXT NOT NULL,
			base_name TEXT NOT NULL,
			suffix_oid TEXT NOT NULL,
			resolved_oid TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX raw_definitions_base_name_idx
			ON raw_definitions(base_name)
			WHERE resolved_oid = '' AND base_name <> ''`,
		`CREATE INDEX raw_definitions_resolved_oid_idx
			ON raw_definitions(resolved_oid)
			WHERE resolved_oid <> ''`,
		`CREATE TABLE entries (
			id INTEGER PRIMARY KEY,
			oid TEXT NOT NULL,
			name TEXT NOT NULL,
			kind TEXT NOT NULL,
			module TEXT NOT NULL,
			description TEXT NOT NULL,
			primary_path TEXT NOT NULL,
			name_text TEXT NOT NULL,
			module_text TEXT NOT NULL,
			description_text TEXT NOT NULL,
			path_text TEXT NOT NULL,
			search_text TEXT NOT NULL
		)`,
		`CREATE UNIQUE INDEX entries_unique_idx ON entries(oid, name, kind)`,
		`CREATE INDEX entries_oid_idx ON entries(oid)`,
		`CREATE TABLE entry_paths (
			entry_id INTEGER NOT NULL,
			file_path TEXT NOT NULL,
			PRIMARY KEY(entry_id, file_path),
			FOREIGN KEY(entry_id) REFERENCES entries(id) ON DELETE CASCADE
		)`,
		`CREATE VIRTUAL TABLE entry_fts USING fts5(
			entry_id UNINDEXED,
			name,
			module,
			description,
			path_text,
			search_text,
			tokenize = 'unicode61 remove_diacritics 2'
		)`,
	}

	for _, stmt := range statements {
		if _, err := db.Exec(stmt); err != nil {
			return err
		}
	}
	return nil
}

func insertSeedOIDs(db *sql.DB, items map[string]string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO seed_oids(name, oid) VALUES(?, ?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer stmt.Close()

	knownStmt, err := tx.Prepare(`INSERT OR IGNORE INTO known_oids(name, oid) VALUES(?, ?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer knownStmt.Close()

	keys := make([]string, 0, len(items))
	for name := range items {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	for _, name := range keys {
		oid := items[name]
		if _, err := stmt.Exec(name, oid); err != nil {
			tx.Rollback()
			return err
		}
		if _, err := knownStmt.Exec(name, oid); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func parseMIBFilesToSQLite(db *sql.DB, paths []string, reporter *progressReporter) (int, error) {
	if len(paths) == 0 {
		reporter.Printf("no MIB candidate files found")
		return 0, nil
	}

	workers := runtime.NumCPU()
	if workers < 2 {
		workers = 2
	}
	if workers > len(paths) {
		workers = len(paths)
	}
	reporter.Printf("using %d parser workers for %d files", workers, len(paths))

	in := make(chan string, workers)
	out := make(chan parsedFile, workers)
	errCh := make(chan error, 1)
	var completed atomic.Int64

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range in {
				parsed, err := parseSingleMIBFile(path)
				if err != nil {
					select {
					case errCh <- err:
					default:
					}
					return
				}
				out <- parsed
				done := completed.Add(1)
				if shouldReportParseProgress(done, int64(len(paths))) {
					reporter.Printf("parsed %d/%d files (%.0f%%)", done, len(paths), float64(done)*100/float64(len(paths)))
				}
			}
		}()
	}

	go func() {
		for _, path := range paths {
			in <- path
		}
		close(in)
		wg.Wait()
		close(out)
	}()

	total := 0
	batch := make([]definition, 0, sqliteDefinitionBatchSize)
	for parsed := range out {
		total += len(parsed.Definitions)
		batch = append(batch, parsed.Definitions...)
		if len(batch) >= sqliteDefinitionBatchSize {
			if err := insertDefinitionBatch(db, batch); err != nil {
				return 0, err
			}
			batch = batch[:0]
		}
	}
	if len(batch) > 0 {
		if err := insertDefinitionBatch(db, batch); err != nil {
			return 0, err
		}
	}

	select {
	case err := <-errCh:
		return 0, err
	default:
	}
	return total, nil
}

func insertDefinitionBatch(db *sql.DB, defs []definition) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT INTO raw_definitions(
		name, kind, module, description, file_path, assign_expr, base_name, suffix_oid, resolved_oid
	) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer stmt.Close()

	for _, def := range defs {
		if _, err := stmt.Exec(
			def.Name,
			def.Kind,
			def.Module,
			def.Description,
			def.FilePath,
			def.AssignExpr,
			def.BaseName,
			def.SuffixOID,
			def.ResolvedOID,
		); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func resolveDefinitionsInSQLite(db *sql.DB, reporter *progressReporter) (int, []string, error) {
	if _, err := db.Exec(`INSERT OR IGNORE INTO known_oids(name, oid)
		SELECT name, resolved_oid
		FROM raw_definitions
		WHERE resolved_oid <> ''`); err != nil {
		return 0, nil, err
	}

	for round := 1; ; round++ {
		result, err := db.Exec(`UPDATE raw_definitions
			SET resolved_oid = (
				SELECT CASE
					WHEN raw_definitions.suffix_oid = '' THEN known_oids.oid
					ELSE known_oids.oid || '.' || raw_definitions.suffix_oid
				END
				FROM known_oids
				WHERE known_oids.name = raw_definitions.base_name
			)
			WHERE resolved_oid = ''
			  AND base_name <> ''
			  AND EXISTS (
				SELECT 1
				FROM known_oids
				WHERE known_oids.name = raw_definitions.base_name
			  )`)
		if err != nil {
			return 0, nil, err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return 0, nil, err
		}
		if rows == 0 {
			break
		}
		reporter.Printf("resolve round %d: %d definitions", round, rows)
		if _, err := db.Exec(`INSERT OR IGNORE INTO known_oids(name, oid)
			SELECT name, resolved_oid
			FROM raw_definitions
			WHERE resolved_oid <> ''`); err != nil {
			return 0, nil, err
		}
	}

	resolvedDefs, err := querySQLiteInt(db, `SELECT COUNT(*) FROM raw_definitions WHERE resolved_oid <> ''`)
	if err != nil {
		return 0, nil, err
	}
	unresolved, err := loadUnresolvedSample(db, 12)
	if err != nil {
		return 0, nil, err
	}
	reporter.Printf("resolve complete: %d resolved, %d unresolved", resolvedDefs, len(unresolved))
	return resolvedDefs, unresolved, nil
}

func materializeEntriesInSQLite(db *sql.DB, reporter *progressReporter) (int, error) {
	tx, err := db.Begin()
	if err != nil {
		return 0, err
	}
	rows, err := tx.Query(`SELECT resolved_oid, name, kind, module, description, file_path
		FROM raw_definitions
		WHERE resolved_oid <> ''
		ORDER BY resolved_oid, name, kind, file_path`)
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	defer rows.Close()

	insertEntryStmt, err := tx.Prepare(`INSERT INTO entries(
		oid, name, kind, module, description, primary_path, name_text, module_text, description_text, path_text, search_text
	) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	defer insertEntryStmt.Close()

	insertPathStmt, err := tx.Prepare(`INSERT INTO entry_paths(entry_id, file_path) VALUES(?, ?)`)
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	defer insertPathStmt.Close()

	insertFTSStmt, err := tx.Prepare(`INSERT INTO entry_fts(rowid, entry_id, name, module, description, path_text, search_text)
		VALUES(?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	defer insertFTSStmt.Close()

	var current *entryBuilder
	uniqueEntries := 0
	for rows.Next() {
		var resolvedOID, name, kind, module, description, filePath string
		if err := rows.Scan(&resolvedOID, &name, &kind, &module, &description, &filePath); err != nil {
			tx.Rollback()
			return 0, err
		}

		if current == nil || current.oid != resolvedOID || current.name != name || current.kind != kind {
			if current != nil {
				if err := flushEntryBuilder(insertEntryStmt, insertPathStmt, insertFTSStmt, current); err != nil {
					tx.Rollback()
					return 0, err
				}
				uniqueEntries++
			}
			current = &entryBuilder{
				oid:     resolvedOID,
				name:    name,
				kind:    kind,
				pathSet: make(map[string]struct{}),
			}
		}
		current.add(module, description, filePath)
	}
	if err := rows.Err(); err != nil {
		tx.Rollback()
		return 0, err
	}
	if current != nil {
		if err := flushEntryBuilder(insertEntryStmt, insertPathStmt, insertFTSStmt, current); err != nil {
			tx.Rollback()
			return 0, err
		}
		uniqueEntries++
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	reporter.Printf("merge complete: %d unique entries", uniqueEntries)
	return uniqueEntries, nil
}

func (b *entryBuilder) add(module string, description string, filePath string) {
	if b.module == "" && module != "" {
		b.module = module
	}
	if len(description) > len(b.description) {
		b.description = description
	}
	if _, exists := b.pathSet[filePath]; !exists {
		b.pathSet[filePath] = struct{}{}
		b.paths = append(b.paths, filePath)
	}
}

func flushEntryBuilder(insertEntryStmt *sql.Stmt, insertPathStmt *sql.Stmt, insertFTSStmt *sql.Stmt, builder *entryBuilder) error {
	sort.Strings(builder.paths)
	item := entry{
		Name:        builder.name,
		OID:         builder.oid,
		Kind:        builder.kind,
		Module:      builder.module,
		Description: builder.description,
		Paths:       append([]string(nil), builder.paths...),
	}
	item.PrimaryPath = pickPrimaryPath(item.Paths)
	item.SearchText = buildSearchText(item)

	nameText := normalizeText(item.Name)
	moduleText := normalizeText(item.Module)
	descriptionText := normalizeText(item.Description)
	pathText := normalizeText(strings.Join(item.Paths, " "))

	result, err := insertEntryStmt.Exec(
		item.OID,
		item.Name,
		item.Kind,
		item.Module,
		item.Description,
		item.PrimaryPath,
		nameText,
		moduleText,
		descriptionText,
		pathText,
		item.SearchText,
	)
	if err != nil {
		return err
	}
	entryID, err := result.LastInsertId()
	if err != nil {
		return err
	}

	for _, filePath := range item.Paths {
		if _, err := insertPathStmt.Exec(entryID, filePath); err != nil {
			return err
		}
	}
	if _, err := insertFTSStmt.Exec(
		entryID,
		entryID,
		normalizeFTSText(item.Name),
		normalizeFTSText(item.Module),
		normalizeFTSText(item.Description),
		normalizeFTSText(strings.Join(item.Paths, " ")),
		normalizeFTSText(item.SearchText),
	); err != nil {
		return err
	}
	return nil
}

func writeSQLiteStats(db *sql.DB, stats sqliteIndexStats) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}

	metaStmt, err := tx.Prepare(`INSERT OR REPLACE INTO metadata(key, value) VALUES(?, ?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer metaStmt.Close()

	values := map[string]string{
		"schema_version":  strconv.Itoa(sqliteSchemaVersion),
		"built_at":        stats.BuiltAt.Format(time.RFC3339),
		"candidate_files": strconv.Itoa(stats.CandidateFiles),
		"oid_files":       strconv.Itoa(stats.OIDFiles),
		"parsed_defs":     strconv.Itoa(stats.ParsedDefs),
		"resolved_defs":   strconv.Itoa(stats.ResolvedDefs),
		"unique_entries":  strconv.Itoa(stats.UniqueEntries),
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, err := metaStmt.Exec(key, values[key]); err != nil {
			tx.Rollback()
			return err
		}
	}

	if _, err := tx.Exec(`DELETE FROM source_roots`); err != nil {
		tx.Rollback()
		return err
	}
	rootStmt, err := tx.Prepare(`INSERT INTO source_roots(root) VALUES(?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer rootStmt.Close()
	for _, root := range stats.SourceRoots {
		if _, err := rootStmt.Exec(root); err != nil {
			tx.Rollback()
			return err
		}
	}

	if _, err := tx.Exec(`DELETE FROM unresolved_sample`); err != nil {
		tx.Rollback()
		return err
	}
	sampleStmt, err := tx.Prepare(`INSERT INTO unresolved_sample(seq, sample) VALUES(?, ?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	defer sampleStmt.Close()
	for i, sample := range stats.UnresolvedSample {
		if _, err := sampleStmt.Exec(i+1, sample); err != nil {
			tx.Rollback()
			return err
		}
	}

	return tx.Commit()
}

func loadSQLiteStats(db *sql.DB) (sqliteIndexStats, error) {
	stats := sqliteIndexStats{}

	metaRows, err := db.Query(`SELECT key, value FROM metadata`)
	if err != nil {
		return sqliteIndexStats{}, err
	}
	defer metaRows.Close()

	meta := make(map[string]string)
	for metaRows.Next() {
		var key, value string
		if err := metaRows.Scan(&key, &value); err != nil {
			return sqliteIndexStats{}, err
		}
		meta[key] = value
	}
	if err := metaRows.Err(); err != nil {
		return sqliteIndexStats{}, err
	}
	if meta["built_at"] != "" {
		stats.BuiltAt, err = time.Parse(time.RFC3339, meta["built_at"])
		if err != nil {
			return sqliteIndexStats{}, err
		}
	}
	stats.CandidateFiles = atoiOrZero(meta["candidate_files"])
	stats.OIDFiles = atoiOrZero(meta["oid_files"])
	stats.ParsedDefs = atoiOrZero(meta["parsed_defs"])
	stats.ResolvedDefs = atoiOrZero(meta["resolved_defs"])
	stats.UniqueEntries = atoiOrZero(meta["unique_entries"])

	rootRows, err := db.Query(`SELECT root FROM source_roots ORDER BY root`)
	if err != nil {
		return sqliteIndexStats{}, err
	}
	defer rootRows.Close()
	for rootRows.Next() {
		var root string
		if err := rootRows.Scan(&root); err != nil {
			return sqliteIndexStats{}, err
		}
		stats.SourceRoots = append(stats.SourceRoots, root)
	}
	if err := rootRows.Err(); err != nil {
		return sqliteIndexStats{}, err
	}

	sampleRows, err := db.Query(`SELECT sample FROM unresolved_sample ORDER BY seq`)
	if err != nil {
		return sqliteIndexStats{}, err
	}
	defer sampleRows.Close()
	for sampleRows.Next() {
		var sample string
		if err := sampleRows.Scan(&sample); err != nil {
			return sqliteIndexStats{}, err
		}
		stats.UnresolvedSample = append(stats.UnresolvedSample, sample)
	}
	if err := sampleRows.Err(); err != nil {
		return sqliteIndexStats{}, err
	}

	return stats, nil
}

func loadUnresolvedSample(db *sql.DB, limit int) ([]string, error) {
	rows, err := db.Query(`SELECT name, assign_expr, file_path
		FROM raw_definitions
		WHERE resolved_oid = ''
		ORDER BY name, file_path
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	samples := make([]string, 0, limit)
	for rows.Next() {
		var name, assignExpr, filePath string
		if err := rows.Scan(&name, &assignExpr, &filePath); err != nil {
			return nil, err
		}
		samples = append(samples, fmt.Sprintf("%s (%s) [%s]", name, assignExpr, filepath.Base(filePath)))
	}
	return samples, rows.Err()
}

func loadEntriesByOID(db *sql.DB, oid string) ([]entry, error) {
	rows, err := db.Query(`SELECT id, oid, name, kind, module, description, primary_path
		FROM entries
		WHERE oid = ?
		ORDER BY name`, oid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	records := make([]sqliteEntryRecord, 0)
	for rows.Next() {
		var record sqliteEntryRecord
		if err := rows.Scan(
			&record.ID,
			&record.Entry.OID,
			&record.Entry.Name,
			&record.Entry.Kind,
			&record.Entry.Module,
			&record.Entry.Description,
			&record.Entry.PrimaryPath,
		); err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, nil
	}

	if err := hydrateEntryPaths(db, records); err != nil {
		return nil, err
	}
	out := make([]entry, 0, len(records))
	for _, record := range records {
		out = append(out, record.Entry)
	}
	return out, nil
}

func loadSuggestCandidates(db *sql.DB, matchExpr string) ([]sqliteEntryRecord, error) {
	rows, err := db.Query(`SELECT
			e.id,
			e.oid,
			e.name,
			e.kind,
			e.module,
			e.description,
			e.primary_path,
			e.name_text,
			e.module_text,
			e.description_text,
			e.path_text,
			e.search_text
		FROM entry_fts
		JOIN entries e ON e.id = entry_fts.entry_id
		WHERE entry_fts MATCH ?
		ORDER BY bm25(entry_fts), e.oid
		LIMIT ?`, matchExpr, sqliteSuggestCandidateScan)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	records := make([]sqliteEntryRecord, 0, sqliteSuggestCandidateScan)
	for rows.Next() {
		var record sqliteEntryRecord
		if err := rows.Scan(
			&record.ID,
			&record.Entry.OID,
			&record.Entry.Name,
			&record.Entry.Kind,
			&record.Entry.Module,
			&record.Entry.Description,
			&record.Entry.PrimaryPath,
			&record.NameText,
			&record.ModuleText,
			&record.DescriptionText,
			&record.PathText,
			&record.SearchText,
		); err != nil {
			return nil, err
		}
		record.Entry.SearchText = record.SearchText
		records = append(records, record)
	}
	return records, rows.Err()
}

func hydrateEntryPaths(db *sql.DB, records []sqliteEntryRecord) error {
	ids := make([]int64, 0, len(records))
	for _, record := range records {
		ids = append(ids, record.ID)
	}

	pathMap, err := loadEntryPathsMap(db, ids)
	if err != nil {
		return err
	}
	for i := range records {
		records[i].Entry.Paths = append([]string(nil), pathMap[records[i].ID]...)
		if records[i].Entry.PrimaryPath == "" {
			records[i].Entry.PrimaryPath = pickPrimaryPath(records[i].Entry.Paths)
		}
	}
	return nil
}

func loadEntryPathsMap(db *sql.DB, ids []int64) (map[int64][]string, error) {
	result := make(map[int64][]string, len(ids))
	if len(ids) == 0 {
		return result, nil
	}

	const chunkSize = 200
	for start := 0; start < len(ids); start += chunkSize {
		end := start + chunkSize
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[start:end]
		placeholders := make([]string, 0, len(chunk))
		args := make([]any, 0, len(chunk))
		for _, id := range chunk {
			placeholders = append(placeholders, "?")
			args = append(args, id)
		}

		rows, err := db.Query(`SELECT entry_id, file_path
			FROM entry_paths
			WHERE entry_id IN (`+strings.Join(placeholders, ",")+`)
			ORDER BY file_path`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var entryID int64
			var filePath string
			if err := rows.Scan(&entryID, &filePath); err != nil {
				rows.Close()
				return nil, err
			}
			result[entryID] = append(result[entryID], filePath)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return result, nil
}

func buildFTSMatchExpression(rawTokens []string, expandedTokens []string) string {
	termSet := make(map[string]struct{})
	for _, token := range append(append([]string(nil), rawTokens...), expandedTokens...) {
		for _, term := range strings.Fields(normalizeFTSText(token)) {
			if len([]rune(term)) < 2 && !isDecimalToken(term) {
				continue
			}
			termSet[term] = struct{}{}
		}
	}

	terms := make([]string, 0, len(termSet))
	for term := range termSet {
		terms = append(terms, term)
	}
	sort.Strings(terms)
	if len(terms) == 0 {
		return ""
	}

	clauses := make([]string, 0, len(terms))
	for _, term := range terms {
		clauses = append(clauses, term+"*")
	}
	return strings.Join(clauses, " OR ")
}

func normalizeFTSText(text string) string {
	var builder strings.Builder
	builder.Grow(len(text))
	lastSpace := true
	for _, r := range strings.ToLower(text) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.In(r, unicode.Han) {
			builder.WriteRune(r)
			lastSpace = false
			continue
		}
		if !lastSpace {
			builder.WriteByte(' ')
			lastSpace = true
		}
	}
	return strings.TrimSpace(builder.String())
}

func querySQLiteInt(db *sql.DB, query string, args ...any) (int, error) {
	var value int
	if err := db.QueryRow(query, args...).Scan(&value); err != nil {
		return 0, err
	}
	return value, nil
}

func atoiOrZero(text string) int {
	value, err := strconv.Atoi(text)
	if err != nil {
		return 0
	}
	return value
}
