package engine

import (
	"bufio"
	"compress/gzip"
	"encoding/gob"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

var (
	moduleNameRx  = regexp.MustCompile(`(?mi)^[ \t]*([A-Za-z][A-Za-z0-9-]*)[ \t]+DEFINITIONS[ \t]+::=[ \t]+BEGIN`)
	symbolBlockRx = regexp.MustCompile(`(?mis)^[ \t]*([A-Za-z][A-Za-z0-9-]*)[ \t]+(OBJECT IDENTIFIER|MODULE-IDENTITY|OBJECT-TYPE|NOTIFICATION-TYPE|OBJECT-IDENTITY|MODULE-COMPLIANCE|OBJECT-GROUP|NOTIFICATION-GROUP|AGENT-CAPABILITIES)\b.*?::=[ \t]*\{[ \t]*([^}]*)[ \t]*\}`)
	descriptionRx = regexp.MustCompile(`(?is)\bDESCRIPTION\b\s+"([^"]*)"`)
	oidLineRx     = regexp.MustCompile(`^\s*"([^"]+)"\s+"([0-9.]+)"\s*$`)
)

var mibTextExtensions = map[string]struct{}{
	".mib": {},
	".my":  {},
	".mi2": {},
	".smi": {},
}

var seededOIDs = map[string]string{
	"ccitt":             "0",
	"itu-t":             "0",
	"iso":               "1",
	"org":               "1.3",
	"dod":               "1.3.6",
	"internet":          "1.3.6.1",
	"directory":         "1.3.6.1.1",
	"mgmt":              "1.3.6.1.2",
	"mib-2":             "1.3.6.1.2.1",
	"experimental":      "1.3.6.1.3",
	"private":           "1.3.6.1.4",
	"enterprises":       "1.3.6.1.4.1",
	"security":          "1.3.6.1.5",
	"snmpV2":            "1.3.6.1.6",
	"snmpDomains":       "1.3.6.1.6.1",
	"snmpProxys":        "1.3.6.1.6.2",
	"snmpModules":       "1.3.6.1.6.3",
	"zeroDotZero":       "0.0",
	"joint-iso-ccitt":   "2",
	"joint-iso-itu-t":   "2",
	"transmission":      "1.3.6.1.2.1.10",
	"experimental.0":    "1.3.6.1.3.0",
	"private.0":         "1.3.6.1.4.0",
	"enterprises.0":     "1.3.6.1.4.1.0",
	"security.0":        "1.3.6.1.5.0",
	"snmpModules.0":     "1.3.6.1.6.3.0",
	"zeroDotZero.0":     "0.0.0",
	"internet.0":        "1.3.6.1.0",
	"mib-2.0":           "1.3.6.1.2.1.0",
	"joint-iso-ccitt.0": "2.0",
}

type synonymRule struct {
	triggers []string
	terms    []string
}

var synonymRules = []synonymRule{
	{triggers: []string{"cpu", "處理器", "cpu使用率", "cpu 使用率"}, terms: []string{"cpu", "processor", "utilization", "load", "process"}},
	{triggers: []string{"記憶體", "内存", "memory", "ram", "mem"}, terms: []string{"memory", "mem", "buffer", "cache", "usage"}},
	{triggers: []string{"溫度", "temperature", "temp", "熱"}, terms: []string{"temperature", "temp", "sensor", "thermal"}},
	{triggers: []string{"風扇", "fan"}, terms: []string{"fan", "cooling", "sensor"}},
	{triggers: []string{"電源", "power", "供電", "瓦數", "電壓", "電流"}, terms: []string{"power", "supply", "poe", "voltage", "current", "watt"}},
	{triggers: []string{"poe", "供電"}, terms: []string{"poe", "power", "ethernet"}},
	{triggers: []string{"序號", "serial", "sn"}, terms: []string{"serial", "serialnumber", "serialnum", "sysserial"}},
	{triggers: []string{"版本", "韌體", "firmware", "software", "os version"}, terms: []string{"version", "firmware", "software", "image", "build"}},
	{triggers: []string{"埠", "port", "介面", "interface"}, terms: []string{"port", "interface", "ifindex", "ifname", "ethernet"}},
	{triggers: []string{"流量", "traffic", "頻寬", "吞吐"}, terms: []string{"traffic", "octet", "throughput", "in", "out", "counter"}},
	{triggers: []string{"錯誤", "掉包", "crc", "error", "discard", "drop"}, terms: []string{"error", "discard", "drop", "crc", "fault"}},
	{triggers: []string{"uplink", "上聯", "鄰居", "neighbor", "lldp", "cdp"}, terms: []string{"lldp", "cdp", "neighbor", "topology"}},
	{triggers: []string{"mac", "mac位址", "mac 位址", "fdb"}, terms: []string{"mac", "address", "fdb", "bridge"}},
	{triggers: []string{"arp"}, terms: []string{"arp", "address"}},
	{triggers: []string{"vlan"}, terms: []string{"vlan", "bridge"}},
	{triggers: []string{"光模組", "收發器", "transceiver", "sfp", "optic", "optical", "ddm"}, terms: []string{"transceiver", "sfp", "optical", "ddm", "fiber"}},
	{triggers: []string{"ping", "延遲", "latency", "rtt"}, terms: []string{"ping", "rtt", "latency", "response"}},
	{triggers: []string{"路由", "routing", "route"}, terms: []string{"route", "routing", "forward"}},
	{triggers: []string{"bgp"}, terms: []string{"bgp", "route", "peer"}},
	{triggers: []string{"ospf"}, terms: []string{"ospf", "route", "neighbor"}},
	{triggers: []string{"stp", "spanning tree"}, terms: []string{"stp", "spanning", "tree", "bridge"}},
	{triggers: []string{"dhcp"}, terms: []string{"dhcp", "lease", "relay", "server"}},
	{triggers: []string{"dns"}, terms: []string{"dns", "resolver", "server"}},
	{triggers: []string{"ntp", "時間", "time", "clock"}, terms: []string{"ntp", "time", "clock"}},
	{triggers: []string{"告警", "alarm", "trap", "notification", "事件"}, terms: []string{"alarm", "trap", "notification", "event"}},
	{triggers: []string{"ups", "電池", "battery"}, terms: []string{"ups", "battery", "power"}},
}

var queryStopwords = map[string]struct{}{
	"查":  {},
	"查詢": {},
	"我要": {},
	"功能": {},
	"幫我": {},
	"找":  {},
	"列出": {},
	"建議": {},
	"請":  {},
	"一下": {},
}

type definition struct {
	Name        string
	Kind        string
	Module      string
	Description string
	FilePath    string
	AssignExpr  string
	BaseName    string
	SuffixOID   string
	ResolvedOID string
}

type entry struct {
	Name        string
	OID         string
	Kind        string
	Module      string
	Description string
	PrimaryPath string
	Paths       []string
	SearchText  string
}

type indexFile struct {
	Version          int
	BuiltAt          time.Time
	SourceRoots      []string
	CandidateFiles   int
	OIDFiles         int
	ParsedDefs       int
	ResolvedDefs     int
	UniqueEntries    int
	UnresolvedSample []string
	Entries          []entry
}

type buildStats struct {
	CandidateFiles int
	OIDFiles       int
	ParsedDefs     int
	ResolvedDefs   int
}

type parsedFile struct {
	Definitions []definition
}

type oidSuggestion struct {
	Entry  entry
	Score  int
	Reason string
}

type progressReporter struct {
	mu              sync.Mutex
	lastStageReport map[string]time.Time
}

func (r *progressReporter) Printf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fmt.Printf(format+"\n", args...)
}

func (r *progressReporter) reportParseActivity(path string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.shouldReportStageLocked("parse-activity", time.Second) {
		return
	}
	fmt.Printf("parsing file: %s\n", progressDisplayPath(path))
}

func (r *progressReporter) reportParseProgress(done, total int64, path string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !shouldReportParseProgress(done, total) && !r.shouldReportStageLocked("parse-progress", 2*time.Second) {
		return
	}
	if r.lastStageReport == nil {
		r.lastStageReport = make(map[string]time.Time)
	}
	r.lastStageReport["parse-progress"] = time.Now()
	fmt.Printf("parsed %d/%d files (%.0f%%): %s\n", done, total, float64(done)*100/float64(total), progressDisplayPath(path))
}

func (r *progressReporter) reportScanProgress(path string, candidateCount, oidCount int) {
	r.mu.Lock()
	defer r.mu.Unlock()

	discovered := int64(candidateCount + oidCount)
	if discovered == 0 {
		return
	}
	if !shouldReportScanProgress(discovered) && !r.shouldReportStageLocked("scan-progress", 2*time.Second) {
		return
	}
	if r.lastStageReport == nil {
		r.lastStageReport = make(map[string]time.Time)
	}
	r.lastStageReport["scan-progress"] = time.Now()
	fmt.Printf("scan progress: %d MIB candidates, %d supplemental .oid files, current: %s\n", candidateCount, oidCount, progressDisplayPath(path))
}

func (r *progressReporter) shouldReportStageLocked(stage string, minInterval time.Duration) bool {
	if r.lastStageReport == nil {
		r.lastStageReport = make(map[string]time.Time)
	}
	last := r.lastStageReport[stage]
	now := time.Now()
	if !last.IsZero() && now.Sub(last) < minInterval {
		return false
	}
	r.lastStageReport[stage] = now
	return true
}

func shouldReportParseProgress(done, total int64) bool {
	if done == 1 || done == total {
		return true
	}
	interval := int64(250)
	switch {
	case total <= 100:
		interval = 1
	case total <= 500:
		interval = 10
	case total <= 2000:
		interval = 25
	case total <= 10000:
		interval = 100
	}
	return done%interval == 0
}

func shouldReportScanProgress(discovered int64) bool {
	if discovered == 1 {
		return true
	}
	interval := int64(500)
	switch {
	case discovered <= 500:
		interval = 50
	case discovered <= 2000:
		interval = 100
	}
	return discovered%interval == 0
}

func progressDisplayPath(path string) string {
	if path == "" {
		return ""
	}
	if wd, err := os.Getwd(); err == nil {
		if rel, err := filepath.Rel(wd, path); err == nil && rel != "" && rel != "." {
			return filepath.Clean(rel)
		}
	}
	parent := filepath.Base(filepath.Dir(path))
	base := filepath.Base(path)
	if parent == "." || parent == string(filepath.Separator) || parent == "" {
		return base
	}
	return filepath.Join(parent, base)
}

func RunBuild(indexPath string, rootArgs []string) error {
	roots, err := normalizeRoots(rootArgs)
	if err != nil {
		return err
	}

	reporter := &progressReporter{}
	reporter.Printf("building index: %s", mustAbs(indexPath))
	reporter.Printf("source roots: %s", strings.Join(roots, ", "))

	result, err := buildSQLiteIndex(indexPath, roots, reporter)
	if err != nil {
		return err
	}

	fmt.Printf("index written: %s\n", mustAbs(indexPath))
	fmt.Printf("source roots: %s\n", strings.Join(result.SourceRoots, ", "))
	fmt.Printf("candidate mib files: %d\n", result.CandidateFiles)
	fmt.Printf("supplemental oid files: %d\n", result.OIDFiles)
	fmt.Printf("parsed definitions: %d\n", result.ParsedDefs)
	fmt.Printf("resolved definitions: %d\n", result.ResolvedDefs)
	fmt.Printf("unique entries: %d\n", result.UniqueEntries)
	if len(result.UnresolvedSample) > 0 {
		fmt.Printf("unresolved sample: %s\n", strings.Join(result.UnresolvedSample, " | "))
	}
	return nil
}

func RunOID(indexPath string, oidArg string) error {
	query, err := normalizeOID(oidArg)
	if err != nil {
		return err
	}

	return runOIDSQLite(indexPath, query)
}

func RunSuggest(indexPath string, limit int, query string) error {
	if query == "" {
		return errors.New("suggest command requires feature text")
	}

	results, err := runSuggestSQLite(indexPath, query, limit)
	if err != nil {
		return err
	}
	if len(results) == 0 {
		return fmt.Errorf("no suitable OID suggestions found for %q", query)
	}

	fmt.Printf("query: %s\n", query)
	for i, item := range results {
		fmt.Printf("\n%d. score=%d reason=%s\n", i+1, item.Score, item.Reason)
		printEntry(item.Entry, "")
	}
	return nil
}

func RunStats(indexPath string) error {
	stats, err := readSQLiteStats(indexPath)
	if err != nil {
		return err
	}

	fmt.Printf("index: %s\n", mustAbs(indexPath))
	fmt.Printf("built at: %s\n", stats.BuiltAt.Format(time.RFC3339))
	fmt.Printf("source roots: %s\n", strings.Join(stats.SourceRoots, ", "))
	fmt.Printf("candidate mib files: %d\n", stats.CandidateFiles)
	fmt.Printf("supplemental oid files: %d\n", stats.OIDFiles)
	fmt.Printf("parsed definitions: %d\n", stats.ParsedDefs)
	fmt.Printf("resolved definitions: %d\n", stats.ResolvedDefs)
	fmt.Printf("unique entries: %d\n", stats.UniqueEntries)
	if len(stats.UnresolvedSample) > 0 {
		fmt.Printf("unresolved sample: %s\n", strings.Join(stats.UnresolvedSample, " | "))
	}
	return nil
}

func DefaultIndexPath() string {
	return "./mib-index.db"
}

func normalizeRoots(inputs []string) ([]string, error) {
	roots := make([]string, 0, len(inputs))
	for _, input := range inputs {
		for _, part := range strings.Split(input, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			abs, err := filepath.Abs(part)
			if err != nil {
				return nil, err
			}
			info, err := os.Stat(abs)
			if err != nil {
				return nil, fmt.Errorf("root not accessible: %s: %w", abs, err)
			}
			if !info.IsDir() {
				return nil, fmt.Errorf("root is not a directory: %s", abs)
			}
			roots = append(roots, filepath.Clean(abs))
		}
	}
	if len(roots) == 0 {
		return nil, errors.New("no valid roots provided")
	}
	return roots, nil
}

func buildIndex(roots []string, reporter *progressReporter) (*indexFile, buildStats, error) {
	reporter.Printf("scanning source roots for MIB and .oid files")
	candidates, oidFiles, err := collectCandidateFiles(roots, reporter)
	if err != nil {
		return nil, buildStats{}, err
	}
	reporter.Printf("scan complete: %d MIB candidates, %d supplemental .oid files", len(candidates), len(oidFiles))

	reporter.Printf("parsing MIB definitions")
	defs, err := parseMIBFiles(candidates, reporter)
	if err != nil {
		return nil, buildStats{}, err
	}
	reporter.Printf("parse complete: %d raw definitions", len(defs))

	reporter.Printf("loading supplemental OID mappings")
	seedMap, err := parseSupplementalOIDFiles(oidFiles)
	if err != nil {
		return nil, buildStats{}, err
	}
	reporter.Printf("loaded %d supplemental OID mappings", len(seedMap))

	for name, oid := range seedMap {
		if _, exists := seededOIDs[name]; !exists {
			seededOIDs[name] = oid
		}
	}

	reporter.Printf("resolving OIDs and merging entries")
	resolvedDefs, unresolved := resolveDefinitions(defs)
	entries := mergeDefinitions(resolvedDefs)
	sort.Slice(entries, func(i, j int) bool {
		return compareOID(entries[i].OID, entries[j].OID) < 0 ||
			(compareOID(entries[i].OID, entries[j].OID) == 0 && entries[i].Name < entries[j].Name)
	})
	reporter.Printf("resolve complete: %d resolved, %d unresolved, %d unique entries", len(resolvedDefs), len(unresolved), len(entries))

	stats := buildStats{
		CandidateFiles: len(candidates),
		OIDFiles:       len(oidFiles),
		ParsedDefs:     len(defs),
		ResolvedDefs:   len(resolvedDefs),
	}

	return &indexFile{
		Version:          1,
		BuiltAt:          time.Now().UTC(),
		SourceRoots:      roots,
		CandidateFiles:   stats.CandidateFiles,
		OIDFiles:         stats.OIDFiles,
		ParsedDefs:       stats.ParsedDefs,
		ResolvedDefs:     stats.ResolvedDefs,
		UniqueEntries:    len(entries),
		UnresolvedSample: sampleUnresolved(unresolved, 12),
		Entries:          entries,
	}, stats, nil
}

func collectCandidateFiles(roots []string, reporter *progressReporter) ([]string, []string, error) {
	var candidates []string
	var oidFiles []string

	for _, root := range roots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			name := strings.ToLower(d.Name())
			switch {
			case isMIBCandidate(name):
				candidates = append(candidates, path)
				if reporter != nil {
					reporter.reportScanProgress(path, len(candidates), len(oidFiles))
				}
			case strings.HasSuffix(name, ".oid"):
				oidFiles = append(oidFiles, path)
				if reporter != nil {
					reporter.reportScanProgress(path, len(candidates), len(oidFiles))
				}
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}

	sort.Strings(candidates)
	sort.Strings(oidFiles)
	return candidates, oidFiles, nil
}

func isMIBCandidate(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	if _, ok := mibTextExtensions[ext]; ok {
		return true
	}
	if ext == ".txt" {
		return strings.Contains(name, "mib") || strings.HasSuffix(name, "-tc.txt") || strings.HasSuffix(name, "-smi.txt")
	}
	if ext != "" {
		return false
	}
	for _, token := range []string{"mib", "-tc", "-smi", "-oid", "-trap", "-traps", "-products"} {
		if strings.Contains(name, token) {
			return true
		}
	}
	return false
}

func parseMIBFiles(paths []string, reporter *progressReporter) ([]definition, error) {
	if len(paths) == 0 {
		reporter.Printf("no MIB candidate files found")
		return nil, nil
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
				reporter.reportParseActivity(path)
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
				reporter.reportParseProgress(done, int64(len(paths)), path)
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

	defs := make([]definition, 0, len(paths)*20)
	for parsed := range out {
		defs = append(defs, parsed.Definitions...)
	}

	select {
	case err := <-errCh:
		return nil, err
	default:
	}

	return defs, nil
}

func parseSingleMIBFile(path string) (parsedFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return parsedFile{}, err
	}
	if len(data) == 0 || bytesContainZero(data) {
		return parsedFile{}, nil
	}

	text := string(data)
	if !strings.Contains(text, "OBJECT IDENTIFIER") &&
		!strings.Contains(text, "OBJECT-TYPE") &&
		!strings.Contains(text, "MODULE-IDENTITY") &&
		!strings.Contains(text, "NOTIFICATION-TYPE") {
		return parsedFile{}, nil
	}

	module := ""
	if match := moduleNameRx.FindStringSubmatch(text); len(match) == 2 {
		module = match[1]
	}

	matches := symbolBlockRx.FindAllStringSubmatch(text, -1)
	defs := make([]definition, 0, len(matches))
	for _, match := range matches {
		desc := ""
		if found := descriptionRx.FindStringSubmatch(match[0]); len(found) == 2 {
			desc = cleanDescription(found[1])
		}
		defs = append(defs, definition{
			Name:        match[1],
			Kind:        strings.TrimSpace(match[2]),
			Module:      module,
			Description: desc,
			FilePath:    mustAbs(path),
			AssignExpr:  normalizeAssignExpr(match[3]),
		})
		baseName, suffixOID, resolvedOID := parseAssignExprParts(defs[len(defs)-1].AssignExpr)
		defs[len(defs)-1].BaseName = baseName
		defs[len(defs)-1].SuffixOID = suffixOID
		defs[len(defs)-1].ResolvedOID = resolvedOID
	}

	return parsedFile{Definitions: defs}, nil
}

func parseSupplementalOIDFiles(paths []string) (map[string]string, error) {
	result := make(map[string]string)
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := scanner.Text()
			match := oidLineRx.FindStringSubmatch(line)
			if len(match) != 3 {
				continue
			}
			name := strings.TrimSpace(match[1])
			oid := strings.TrimSpace(match[2])
			if name == "" || oid == "" {
				continue
			}
			if _, exists := result[name]; !exists {
				result[name] = oid
			}
		}
		if err := scanner.Err(); err != nil {
			file.Close()
			return nil, err
		}
		file.Close()
	}
	return result, nil
}

func resolveDefinitions(defs []definition) ([]definition, []definition) {
	known := make(map[string]string, len(seededOIDs)+len(defs))
	for name, oid := range seededOIDs {
		known[name] = oid
	}

	remaining := make([]definition, len(defs))
	copy(remaining, defs)
	resolved := make([]definition, 0, len(defs))

	progress := true
	for progress && len(remaining) > 0 {
		progress = false
		next := make([]definition, 0, len(remaining))
		for _, def := range remaining {
			oid, ok := resolveAssignExpr(def.AssignExpr, known)
			if !ok {
				next = append(next, def)
				continue
			}
			def.ResolvedOID = oid
			resolved = append(resolved, def)
			if existing, exists := known[def.Name]; !exists || existing == oid {
				known[def.Name] = oid
			}
			progress = true
		}
		remaining = next
	}

	return resolved, remaining
}

func resolveAssignExpr(expr string, known map[string]string) (string, bool) {
	tokens := strings.Fields(expr)
	if len(tokens) == 0 {
		return "", false
	}

	var result []string
	baseResolved := false

	for _, token := range tokens {
		token = strings.Trim(token, ",")
		if token == "" {
			continue
		}

		if n, ok := parseNamedNumber(token); ok {
			result = append(result, strconv.Itoa(n))
			baseResolved = true
			continue
		}

		if isDecimalToken(token) {
			result = append(result, token)
			baseResolved = true
			continue
		}

		oid, ok := known[token]
		if !ok {
			return "", false
		}
		if baseResolved {
			return "", false
		}
		result = append(result, strings.Split(oid, ".")...)
		baseResolved = true
	}

	if len(result) == 0 {
		return "", false
	}
	return strings.Join(result, "."), true
}

func parseNamedNumber(token string) (int, bool) {
	open := strings.IndexByte(token, '(')
	close := strings.IndexByte(token, ')')
	if open <= 0 || close <= open+1 || close != len(token)-1 {
		return 0, false
	}
	num, err := strconv.Atoi(token[open+1 : close])
	if err != nil {
		return 0, false
	}
	return num, true
}

func mergeDefinitions(defs []definition) []entry {
	merged := make(map[string]*entry, len(defs))
	for _, def := range defs {
		if def.ResolvedOID == "" {
			continue
		}
		key := def.ResolvedOID + "|" + def.Name + "|" + def.Kind
		item, exists := merged[key]
		if !exists {
			item = &entry{
				Name:        def.Name,
				OID:         def.ResolvedOID,
				Kind:        def.Kind,
				Module:      def.Module,
				Description: def.Description,
				PrimaryPath: def.FilePath,
				Paths:       []string{def.FilePath},
			}
			item.SearchText = buildSearchText(*item)
			merged[key] = item
			continue
		}

		if len(def.Description) > len(item.Description) {
			item.Description = def.Description
		}
		if item.Module == "" && def.Module != "" {
			item.Module = def.Module
		}
		if !containsString(item.Paths, def.FilePath) {
			item.Paths = append(item.Paths, def.FilePath)
		}
		item.PrimaryPath = pickPrimaryPath(item.Paths)
		item.SearchText = buildSearchText(*item)
	}

	entries := make([]entry, 0, len(merged))
	for _, item := range merged {
		sort.Strings(item.Paths)
		item.PrimaryPath = pickPrimaryPath(item.Paths)
		item.SearchText = buildSearchText(*item)
		entries = append(entries, *item)
	}
	return entries
}

func scoreSuggestions(entries []entry, query string, limit int) []oidSuggestion {
	rawTokens, expandedTokens, phrase := expandQuery(query)
	results := make([]oidSuggestion, 0, limit)

	for _, item := range entries {
		score, reason := scoreEntry(item, rawTokens, expandedTokens, phrase)
		if score <= 0 {
			continue
		}
		results = append(results, oidSuggestion{
			Entry:  item,
			Score:  score,
			Reason: reason,
		})
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		return compareOID(results[i].Entry.OID, results[j].Entry.OID) < 0
	})

	if limit > 0 && len(results) > limit {
		results = results[:limit]
	}
	return results
}

func scoreNormalizedEntry(nameText string, moduleText string, pathText string, descText string, allText string, kind string, rawTokens []string, expandedTokens []string, phrase string) (int, string) {
	score := 0
	matched := make([]string, 0, len(expandedTokens))
	rawMatched := 0

	if phrase != "" {
		switch {
		case strings.Contains(nameText, phrase):
			score += 70
			matched = append(matched, "phrase:name")
		case strings.Contains(moduleText, phrase):
			score += 45
			matched = append(matched, "phrase:module")
		case strings.Contains(pathText, phrase):
			score += 35
			matched = append(matched, "phrase:path")
		case strings.Contains(descText, phrase):
			score += 30
			matched = append(matched, "phrase:desc")
		}
	}

	for _, token := range rawTokens {
		switch {
		case strings.Contains(nameText, token):
			score += 55
			rawMatched++
			matched = append(matched, token+":name")
		case strings.Contains(moduleText, token):
			score += 40
			rawMatched++
			matched = append(matched, token+":module")
		case strings.Contains(pathText, token):
			score += 32
			rawMatched++
			matched = append(matched, token+":path")
		case strings.Contains(descText, token):
			score += 20
			rawMatched++
			matched = append(matched, token+":desc")
		}
	}

	if requiresRawMatch(rawTokens) && rawMatched == 0 {
		return 0, ""
	}

	if rawMatched > 1 {
		score += rawMatched * 12
	}

	rawTokenSet := make(map[string]struct{}, len(rawTokens))
	for _, token := range rawTokens {
		rawTokenSet[token] = struct{}{}
	}

	for _, token := range expandedTokens {
		if _, exists := rawTokenSet[token]; exists {
			continue
		}
		switch {
		case strings.Contains(nameText, token):
			score += 35
			matched = append(matched, token+":name")
		case strings.Contains(moduleText, token):
			score += 24
			matched = append(matched, token+":module")
		case strings.Contains(pathText, token):
			score += 18
			matched = append(matched, token+":path")
		case strings.Contains(descText, token):
			score += 12
			matched = append(matched, token+":desc")
		case strings.Contains(allText, token):
			score += 5
			matched = append(matched, token+":search")
		}
	}

	switch kind {
	case "OBJECT-TYPE":
		score += 12
	case "NOTIFICATION-TYPE":
		score += 6
	case "MODULE-IDENTITY":
		score -= 4
	}

	if score < 25 {
		return 0, ""
	}

	return score, strings.Join(uniqueStrings(matched), ", ")
}

func scoreEntry(item entry, rawTokens []string, expandedTokens []string, phrase string) (int, string) {
	return scoreNormalizedEntry(
		normalizeText(item.Name),
		normalizeText(item.Module),
		normalizeText(strings.Join(item.Paths, " ")),
		normalizeText(item.Description),
		item.SearchText,
		item.Kind,
		rawTokens,
		expandedTokens,
		phrase,
	)
}

func expandQuery(query string) ([]string, []string, string) {
	norm := normalizeText(query)
	rawSet := make(map[string]struct{})
	addNormalizedTokens(rawSet, norm)

	queryLower := strings.ToLower(query)
	expandedSet := make(map[string]struct{}, len(rawSet))
	for token := range rawSet {
		expandedSet[token] = struct{}{}
	}

	for _, rule := range synonymRules {
		matched := false
		for _, trigger := range rule.triggers {
			if strings.Contains(queryLower, strings.ToLower(trigger)) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		for _, term := range rule.terms {
			addNormalizedTokens(expandedSet, term)
		}
	}

	rawTokens := finalizeTokens(rawSet)
	expandedTokens := finalizeTokens(expandedSet)
	return rawTokens, expandedTokens, strings.TrimSpace(norm)
}

func finalizeTokens(tokenSet map[string]struct{}) []string {
	tokens := make([]string, 0, len(tokenSet))
	for token := range tokenSet {
		if _, skip := queryStopwords[token]; skip {
			continue
		}
		if len([]rune(token)) < 2 && !isDecimalToken(token) {
			continue
		}
		tokens = append(tokens, token)
	}
	sort.Strings(tokens)
	return tokens
}

func addNormalizedTokens(dst map[string]struct{}, text string) {
	for _, token := range strings.Fields(normalizeText(text)) {
		dst[token] = struct{}{}
	}
}

func buildSearchText(item entry) string {
	return normalizeText(strings.Join([]string{
		item.Name,
		item.Module,
		item.Description,
		item.PrimaryPath,
		strings.Join(item.Paths, " "),
	}, " "))
}

func normalizeText(text string) string {
	var builder strings.Builder
	builder.Grow(len(text))
	lastSpace := true
	for _, r := range strings.ToLower(text) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || unicode.In(r, unicode.Han) {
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

func cleanDescription(text string) string {
	text = strings.ReplaceAll(text, "\r", " ")
	text = strings.ReplaceAll(text, "\n", " ")
	text = strings.ReplaceAll(text, "\t", " ")
	return strings.Join(strings.Fields(text), " ")
}

func normalizeAssignExpr(expr string) string {
	return strings.Join(strings.Fields(expr), " ")
}

func parseAssignExprParts(expr string) (string, string, string) {
	tokens := strings.Fields(expr)
	if len(tokens) == 0 {
		return "", "", ""
	}

	baseName := ""
	segments := make([]string, 0, len(tokens))
	baseResolved := false

	for _, token := range tokens {
		token = strings.Trim(token, ",")
		if token == "" {
			continue
		}

		if n, ok := parseNamedNumber(token); ok {
			segments = append(segments, strconv.Itoa(n))
			baseResolved = true
			continue
		}
		if isDecimalToken(token) {
			segments = append(segments, token)
			baseResolved = true
			continue
		}
		if baseResolved || baseName != "" {
			return "", "", ""
		}
		baseName = token
	}

	if baseName == "" {
		if len(segments) == 0 {
			return "", "", ""
		}
		return "", "", strings.Join(segments, ".")
	}

	return baseName, strings.Join(segments, "."), ""
}

func normalizeOID(value string) (string, error) {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, ".")
	if value == "" {
		return "", errors.New("empty OID")
	}
	parts := strings.Split(value, ".")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			return "", fmt.Errorf("invalid OID: %s", value)
		}
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return "", fmt.Errorf("invalid OID: %s", value)
		}
		out = append(out, strconv.FormatUint(n, 10))
	}
	return strings.Join(out, "."), nil
}

func compareOID(left, right string) int {
	a := strings.Split(left, ".")
	b := strings.Split(right, ".")
	limit := len(a)
	if len(b) < limit {
		limit = len(b)
	}
	for i := 0; i < limit; i++ {
		ai, _ := strconv.Atoi(a[i])
		bi, _ := strconv.Atoi(b[i])
		if ai < bi {
			return -1
		}
		if ai > bi {
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	default:
		return 0
	}
}

func pickPrimaryPath(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	best := paths[0]
	bestScore := pathPriority(best)
	for _, path := range paths[1:] {
		score := pathPriority(path)
		if score > bestScore || (score == bestScore && path < best) {
			best = path
			bestScore = score
		}
	}
	return best
}

func pathPriority(path string) int {
	score := 0
	lower := strings.ToLower(path)
	if strings.Contains(lower, string(filepath.Separator)+"organizedmibs"+string(filepath.Separator)) {
		score += 40
	}
	if !strings.Contains(lower, "_conflict") {
		score += 10
	}
	switch filepath.Ext(lower) {
	case ".mib", ".my", ".mi2", ".smi":
		score += 8
	case "":
		score += 4
	}
	score -= len(path) / 20
	return score
}

func sampleUnresolved(defs []definition, limit int) []string {
	out := make([]string, 0, limit)
	for _, def := range defs {
		out = append(out, fmt.Sprintf("%s (%s) [%s]", def.Name, def.AssignExpr, filepath.Base(def.FilePath)))
		if len(out) >= limit {
			break
		}
	}
	return out
}

func printEntry(item entry, suffix string) {
	fmt.Printf("  oid: %s\n", item.OID)
	fmt.Printf("  name: %s\n", item.Name)
	fmt.Printf("  kind: %s\n", item.Kind)
	if item.Module != "" {
		fmt.Printf("  module: %s\n", item.Module)
	}
	fmt.Printf("  primary file: %s\n", item.PrimaryPath)
	if len(item.Paths) > 1 {
		fmt.Printf("  all files:\n")
		for _, path := range item.Paths {
			fmt.Printf("    %s\n", path)
		}
	}
	if suffix != "" {
		fmt.Printf("  unmatched suffix: %s\n", suffix)
	}
	if item.Description != "" {
		fmt.Printf("  description: %s\n", truncate(item.Description, 220))
	}
}

func writeIndex(path string, idx *indexFile) error {
	abs := mustAbs(path)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		return err
	}

	file, err := os.Create(abs)
	if err != nil {
		return err
	}
	defer file.Close()

	gz := gzip.NewWriter(file)
	defer gz.Close()

	enc := gob.NewEncoder(gz)
	return enc.Encode(idx)
}

func readIndex(path string) (*indexFile, error) {
	abs := mustAbs(path)
	file, err := os.Open(abs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("index not found: %s; run `go run . build` first", abs)
		}
		return nil, err
	}
	defer file.Close()

	gz, err := gzip.NewReader(file)
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	var idx indexFile
	dec := gob.NewDecoder(gz)
	if err := dec.Decode(&idx); err != nil {
		return nil, err
	}
	return &idx, nil
}

func truncate(text string, max int) string {
	runes := []rune(text)
	if len(runes) <= max {
		return text
	}
	return string(runes[:max]) + "..."
}

func bytesContainZero(data []byte) bool {
	for _, b := range data {
		if b == 0 {
			return true
		}
	}
	return false
}

func containsString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}

func uniqueStrings(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if _, exists := seen[item]; exists {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out
}

func isDecimalToken(text string) bool {
	if text == "" {
		return false
	}
	for _, r := range text {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func requiresRawMatch(tokens []string) bool {
	for _, token := range tokens {
		if hasASCIIAlphaNum(token) {
			return true
		}
	}
	return false
}

func hasASCIIAlphaNum(text string) bool {
	for _, r := range text {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return true
		}
	}
	return false
}

func mustAbs(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	return filepath.Clean(abs)
}
