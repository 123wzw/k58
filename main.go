package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"gopkg.in/yaml.v3"
)

const (
	maxWorkers      = 20
	taskQueueSize   = 1000
	dedupTTLSeconds = 300
	httpTimeout     = 30 * time.Second
)

type Config struct {
	Server struct {
		Port        string `yaml:"port"`
		WebhookPath string `yaml:"webhook_path"`
	} `yaml:"server"`
	Github struct {
		Secret    string `yaml:"secret"`
		Token     string `yaml:"token"`
		APIBaseURL string `yaml:"api_base_url"`
	} `yaml:"github"`
	AutoFix struct {
		Enabled      bool   `yaml:"enabled"`
		CreatePR     bool   `yaml:"create_pr"`
		BranchPrefix string `yaml:"branch_prefix"`
		CommitMessage string `yaml:"commit_message"`
		PRTitle      string `yaml:"pr_title"`
		PRBody       string `yaml:"pr_body"`
	} `yaml:"auto_fix"`
	Prometheus struct {
		MetricsPath string `yaml:"metrics_path"`
	} `yaml:"prometheus"`
	Languages map[string]LanguageConfig `yaml:"languages"`
}

type LanguageConfig struct {
	Enabled          bool     `yaml:"enabled"`
	DefaultVersion   string   `yaml:"default_version"`
	DependencyFiles  []string `yaml:"dependency_files"`
	ImportPatterns   []string `yaml:"import_patterns"`
	CompiledPatterns []*regexp.Regexp
}

type Violation struct {
	Repo       string `json:"repo"`
	Language   string `json:"language"`
	File       string `json:"file"`
	Dependency string `json:"dependency"`
	Commit     string `json:"commit"`
	Timestamp  string `json:"timestamp"`
	Fixed      bool   `json:"fixed"`
	PRURL      string `json:"pr_url,omitempty"`
}

type GitHubPushEvent struct {
	Ref        string `json:"ref"`
	Repository struct {
		Name  string `json:"name"`
		Owner struct {
			Login string `json:"login"`
		} `json:"owner"`
		FullName string `json:"full_name"`
	} `json:"repository"`
	HeadCommit struct {
		ID        string   `json:"id"`
		Message   string   `json:"message"`
		Timestamp string   `json:"timestamp"`
		Added     []string `json:"added"`
		Modified  []string `json:"modified"`
	} `json:"head_commit"`
	Commits []struct {
		ID       string   `json:"id"`
		Added    []string `json:"added"`
		Modified []string `json:"modified"`
		Removed  []string `json:"removed"`
	} `json:"commits"`
}

type ProcessTask struct {
	RepoName     string
	RepoFullName string
	CommitID     string
	Timestamp    string
	File         string
	DeclaredDeps map[string]map[string]bool
	BaseBranch   string
}

type DedupEntry struct {
	Timestamp int64
}

type GitHubBranch struct {
	Ref    string `json:"ref"`
	NodeID string `json:"node_id"`
	URL    string `json:"url"`
	Object struct {
		Type string `json:"type"`
		SHA  string `json:"sha"`
		URL  string `json:"url"`
	} `json:"object"`
}

type GitHubContent struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	SHA     string `json:"sha"`
	Content string `json:"content"`
}

type GitHubCreateFileRequest struct {
	Message string `json:"message"`
	Content string `json:"content"`
	Branch  string `json:"branch"`
	SHA     string `json:"sha,omitempty"`
}

type GitHubCreatePRRequest struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	Head  string `json:"head"`
	Base  string `json:"base"`
}

type GitHubPRResponse struct {
	HTMLURL string `json:"html_url"`
	Number  int    `json:"number"`
}

var (
	config        Config
	violationsMap = make(map[string][]Violation)
	violationsMu  sync.RWMutex

	processedCommits = make(map[string]DedupEntry)
	commitsMu        sync.RWMutex

	taskQueue chan ProcessTask

	httpClient = &http.Client{Timeout: httpTimeout}

	violationCounter = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "dependency_violations_total",
			Help: "Total number of undeclared dependency violations",
		},
		[]string{"repo", "language"},
	)

	webhookCounter = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "webhook_requests_total",
			Help: "Total number of webhook requests",
		},
		[]string{"repo", "status"},
	)

	processingDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "file_processing_duration_seconds",
			Help:    "Duration of file processing",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"language"},
	)

	autoFixCounter = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "autofix_operations_total",
			Help: "Total number of auto-fix operations",
		},
		[]string{"repo", "status"},
	)
)

var (
	builtinPython = map[string]bool{
		"os": true, "sys": true, "re": true, "json": true, "math": true,
		"time": true, "datetime": true, "collections": true, "itertools": true,
		"functools": true, "typing": true, "pathlib": true, "logging": true,
		"argparse": true, "subprocess": true, "threading": true, "asyncio": true,
		"io": true, "string": true, "random": true, "hashlib": true,
	}

	builtinNode = map[string]bool{
		"fs": true, "path": true, "http": true, "https": true, "url": true,
		"os": true, "crypto": true, "events": true, "stream": true, "util": true,
		"buffer": true, "process": true, "timers": true, "console": true,
	}

	builtinGo = map[string]bool{
		"fmt": true, "os": true, "io": true, "strings": true, "strconv": true,
		"time": true, "net/http": true, "encoding/json": true, "sync": true,
		"context": true, "errors": true, "math": true, "regexp": true,
	}
)

func main() {
	loadConfig()
	compilePatterns()
	initWorkerPool()
	go cleanupDedupCache()

	prometheus.MustRegister(violationCounter)
	prometheus.MustRegister(webhookCounter)
	prometheus.MustRegister(processingDuration)
	prometheus.MustRegister(autoFixCounter)

	http.HandleFunc(config.Server.WebhookPath, webhookHandler)
	http.HandleFunc("/violations/", violationsHandler)
	http.HandleFunc("/autofix/", autoFixHandler)
	http.Handle(config.Prometheus.MetricsPath, promhttp.Handler())

	log.Printf("Server starting on port %s", config.Server.Port)
	log.Printf("Auto-fix enabled: %v", config.AutoFix.Enabled)
	log.Fatal(http.ListenAndServe(":"+config.Server.Port, nil))
}

func loadConfig() {
	data, err := os.ReadFile("config.yaml")
	if err != nil {
		log.Fatalf("Error reading config file: %v", err)
	}

	err = yaml.Unmarshal(data, &config)
	if err != nil {
		log.Fatalf("Error parsing config file: %v", err)
	}

	if config.Github.APIBaseURL == "" {
		config.Github.APIBaseURL = "https://api.github.com"
	}
}

func compilePatterns() {
	for lang, langConfig := range config.Languages {
		if !langConfig.Enabled {
			continue
		}
		compiled := make([]*regexp.Regexp, 0, len(langConfig.ImportPatterns))
		for _, pattern := range langConfig.ImportPatterns {
			re, err := regexp.Compile(pattern)
			if err != nil {
				log.Printf("Warning: invalid pattern %s: %v", pattern, err)
				continue
			}
			compiled = append(compiled, re)
		}
		langConfig.CompiledPatterns = compiled
		config.Languages[lang] = langConfig
	}
}

func initWorkerPool() {
	taskQueue = make(chan ProcessTask, taskQueueSize)
	for i := 0; i < maxWorkers; i++ {
		go worker()
	}
	log.Printf("Started %d worker goroutines", maxWorkers)
}

func worker() {
	for task := range taskQueue {
		processFile(task)
	}
}

func cleanupDedupCache() {
	ticker := time.NewTicker(60 * time.Second)
	for range ticker.C {
		now := time.Now().Unix()
		commitsMu.Lock()
		for key, entry := range processedCommits {
			if now-entry.Timestamp > dedupTTLSeconds {
				delete(processedCommits, key)
			}
		}
		commitsMu.Unlock()
	}
}

func isAlreadyProcessed(repo, commitID string) bool {
	key := fmt.Sprintf("%s:%s", repo, commitID)
	commitsMu.RLock()
	_, exists := processedCommits[key]
	commitsMu.RUnlock()
	return exists
}

func markAsProcessed(repo, commitID string) {
	key := fmt.Sprintf("%s:%s", repo, commitID)
	commitsMu.Lock()
	processedCommits[key] = DedupEntry{Timestamp: time.Now().Unix()}
	commitsMu.Unlock()
}

func verifySignature(body []byte, signature string) bool {
	if config.Github.Secret == "" {
		return true
	}

	if !strings.HasPrefix(signature, "sha256=") {
		return false
	}

	hash := hmac.New(sha256.New, []byte(config.Github.Secret))
	hash.Write(body)
	expected := "sha256=" + hex.EncodeToString(hash.Sum(nil))

	return hmac.Equal([]byte(signature), []byte(expected))
}

func webhookHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "Error reading body", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()

	signature := r.Header.Get("X-Hub-Signature-256")
	if !verifySignature(body, signature) {
		http.Error(w, "Invalid signature", http.StatusUnauthorized)
		return
	}

	eventType := r.Header.Get("X-GitHub-Event")
	if eventType != "push" {
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "Ignored event: %s", eventType)
		return
	}

	var pushEvent GitHubPushEvent
	if err := json.Unmarshal(body, &pushEvent); err != nil {
		http.Error(w, "Invalid payload", http.StatusBadRequest)
		return
	}

	repoName := pushEvent.Repository.Name
	commitID := pushEvent.HeadCommit.ID

	if isAlreadyProcessed(repoName, commitID) {
		webhookCounter.WithLabelValues(repoName, "duplicate").Inc()
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, "Already processing commit %s for %s", commitID, repoName)
		return
	}

	markAsProcessed(repoName, commitID)

	go processPushEvent(pushEvent)

	webhookCounter.WithLabelValues(repoName, "success").Inc()

	w.WriteHeader(http.StatusAccepted)
	fmt.Fprintf(w, "Processing started for %s commit %s", repoName, commitID)
}

func processPushEvent(event GitHubPushEvent) {
	startTime := time.Now()
	repoName := event.Repository.Name
	repoFullName := event.Repository.FullName
	commitID := event.HeadCommit.ID
	timestamp := event.HeadCommit.Timestamp
	baseBranch := strings.TrimPrefix(event.Ref, "refs/heads/")

	log.Printf("Starting to process push event for %s, commit %s, branch %s", repoName, commitID, baseBranch)

	allFiles := make(map[string]bool)
	for _, commit := range event.Commits {
		for _, f := range commit.Added {
			allFiles[f] = true
		}
		for _, f := range commit.Modified {
			allFiles[f] = true
		}
	}

	log.Printf("Found %d changed files for %s", len(allFiles), repoName)

	declaredDeps := make(map[string]map[string]bool)
	for lang := range config.Languages {
		declaredDeps[lang] = make(map[string]bool)
	}

	var wg sync.WaitGroup
	depChan := make(chan struct {
		lang string
		file string
	}, len(allFiles))

	go func() {
		for f := range allFiles {
			for lang, langConfig := range config.Languages {
				if !langConfig.Enabled {
					continue
				}
				for _, depFile := range langConfig.DependencyFiles {
					if strings.HasSuffix(f, depFile) {
						depChan <- struct {
							lang string
							file string
						}{lang, f}
					}
				}
			}
		}
		close(depChan)
	}()

	for item := range depChan {
		wg.Add(1)
		go func(lang, file string) {
			defer wg.Done()
			parseDependencyFile(file, lang, declaredDeps[lang])
		}(item.lang, item.file)
	}
	wg.Wait()

	log.Printf("Parsed dependency files for %s in %v", repoName, time.Since(startTime))

	fileCount := 0
	for f := range allFiles {
		lang := detectLanguage(f)
		if lang == "" {
			continue
		}

		langConfig, ok := config.Languages[lang]
		if !ok || !langConfig.Enabled {
			continue
		}

		task := ProcessTask{
			RepoName:     repoName,
			RepoFullName: repoFullName,
			CommitID:     commitID,
			Timestamp:    timestamp,
			File:         f,
			DeclaredDeps: declaredDeps,
			BaseBranch:   baseBranch,
		}

		select {
		case taskQueue <- task:
			fileCount++
		default:
			log.Printf("Warning: task queue full, skipping file %s", f)
		}
	}

	log.Printf("Queued %d source files for processing for %s, total time: %v",
		fileCount, repoName, time.Since(startTime))

	if config.AutoFix.Enabled {
		go func() {
			time.Sleep(2 * time.Second)
			triggerAutoFix(repoFullName, baseBranch, commitID)
		}()
	}
}

func processFile(task ProcessTask) {
	startTime := time.Now()
	lang := detectLanguage(task.File)
	if lang == "" {
		return
	}

	langConfig, ok := config.Languages[lang]
	if !ok || !langConfig.Enabled {
		return
	}

	imports := extractImports(task.File, langConfig.CompiledPatterns)

	for _, imp := range imports {
		if !isDeclaredDependency(imp, lang, task.DeclaredDeps[lang]) {
			violation := Violation{
				Repo:       task.RepoName,
				Language:   lang,
				File:       task.File,
				Dependency: imp,
				Commit:     task.CommitID,
				Timestamp:  task.Timestamp,
				Fixed:      false,
			}

			addViolation(task.RepoName, violation)
			violationCounter.WithLabelValues(task.RepoName, lang).Inc()

			log.Printf("Violation detected: repo=%s, lang=%s, file=%s, dep=%s",
				task.RepoName, lang, task.File, imp)
		}
	}

	processingDuration.WithLabelValues(lang).Observe(time.Since(startTime).Seconds())
}

func detectLanguage(filename string) string {
	switch {
	case strings.HasSuffix(filename, ".py"):
		return "python"
	case strings.HasSuffix(filename, ".js"), strings.HasSuffix(filename, ".ts"),
		strings.HasSuffix(filename, ".jsx"), strings.HasSuffix(filename, ".tsx"):
		return "nodejs"
	case strings.HasSuffix(filename, ".go"):
		return "go"
	default:
		return ""
	}
}

func parseDependencyFile(filename, lang string, deps map[string]bool) {
	data, err := os.ReadFile(filename)
	if err != nil {
		log.Printf("Warning: cannot read %s: %v", filename, err)
		return
	}

	content := string(data)
	lines := strings.Split(content, "\n")

	switch lang {
	case "python":
		if strings.HasSuffix(filename, "requirements.txt") {
			for _, line := range lines {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				pkg := strings.SplitN(line, "==", 2)[0]
				pkg = strings.SplitN(pkg, ">=", 2)[0]
				pkg = strings.SplitN(pkg, "<=", 2)[0]
				pkg = strings.SplitN(pkg, "~=", 2)[0]
				pkg = strings.TrimSpace(pkg)
				if pkg != "" {
					deps[pkg] = true
				}
			}
		}
	case "nodejs":
		var pkgJSON struct {
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		}
		if err := json.Unmarshal(data, &pkgJSON); err == nil {
			for dep := range pkgJSON.Dependencies {
				deps[dep] = true
			}
			for dep := range pkgJSON.DevDependencies {
				deps[dep] = true
			}
		}
	case "go":
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "require ") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					deps[parts[1]] = true
				}
			}
		}
	}
}

func extractImports(filename string, patterns []*regexp.Regexp) []string {
	data, err := os.ReadFile(filename)
	if err != nil {
		log.Printf("Warning: cannot read %s: %v", filename, err)
		return nil
	}

	content := string(data)
	lines := strings.Split(content, "\n")
	imports := make(map[string]bool)

	for _, re := range patterns {
		for _, line := range lines {
			matches := re.FindStringSubmatch(line)
			if len(matches) > 1 {
				imp := matches[1]
				if !isBuiltinModule(imp) {
					imports[imp] = true
				}
			}
		}
	}

	result := make([]string, 0, len(imports))
	for imp := range imports {
		result = append(result, imp)
	}
	return result
}

func isBuiltinModule(module string) bool {
	if builtinPython[module] {
		return true
	}
	if builtinNode[module] {
		return true
	}
	if builtinGo[module] {
		return true
	}
	return false
}

func isDeclaredDependency(importName, lang string, declaredDeps map[string]bool) bool {
	if declaredDeps[importName] {
		return true
	}

	baseName := strings.Split(importName, "/")[0]
	baseName = strings.Split(baseName, ".")[0]

	return declaredDeps[baseName]
}

func addViolation(repo string, violation Violation) {
	violationsMu.Lock()
	defer violationsMu.Unlock()
	violationsMap[repo] = append(violationsMap[repo], violation)
}

func violationsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/violations/")
	if path == "" {
		http.Error(w, "Repository name required", http.StatusBadRequest)
		return
	}

	violationsMu.RLock()
	defer violationsMu.RUnlock()

	repoViolations, ok := violationsMap[path]
	if !ok {
		repoViolations = []Violation{}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"repo":       path,
		"violations": repoViolations,
		"total":      len(repoViolations),
	})
}

func autoFixHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/autofix/")
	parts := strings.SplitN(path, "/", 2)
	if len(parts) < 2 {
		http.Error(w, "Invalid path. Use /autofix/{owner}/{repo}", http.StatusBadRequest)
		return
	}

	repoFullName := fmt.Sprintf("%s/%s", parts[0], parts[1])
	baseBranch := r.URL.Query().Get("branch")
	if baseBranch == "" {
		baseBranch = "main"
	}

	go triggerAutoFix(repoFullName, baseBranch, "")

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":  "started",
		"repo":    repoFullName,
		"branch":  baseBranch,
		"message": "Auto-fix process started",
	})
}

func triggerAutoFix(repoFullName, baseBranch, commitID string) {
	log.Printf("Starting auto-fix for %s (branch: %s)", repoFullName, baseBranch)

	violationsMu.RLock()
	repoParts := strings.Split(repoFullName, "/")
	repoName := repoParts[len(repoParts)-1]
	repoViolations := violationsMap[repoName]
	violationsMu.RUnlock()

	if len(repoViolations) == 0 {
		log.Printf("No violations found for %s, skipping auto-fix", repoFullName)
		autoFixCounter.WithLabelValues(repoName, "no_violations").Inc()
		return
	}

	missingDeps := make(map[string]map[string]bool)
	for _, v := range repoViolations {
		if v.Fixed {
			continue
		}
		if missingDeps[v.Language] == nil {
			missingDeps[v.Language] = make(map[string]bool)
		}
		missingDeps[v.Language][v.Dependency] = true
	}

	if len(missingDeps) == 0 {
		log.Printf("No unfixed violations for %s", repoFullName)
		autoFixCounter.WithLabelValues(repoName, "already_fixed").Inc()
		return
	}

	branchName := fmt.Sprintf("%s%s", config.AutoFix.BranchPrefix, shortSHA(commitID))
	if commitID == "" {
		branchName = fmt.Sprintf("%s%d", config.AutoFix.BranchPrefix, time.Now().Unix())
	}

	if err := createBranch(repoFullName, baseBranch, branchName); err != nil {
		log.Printf("Failed to create branch: %v", err)
		autoFixCounter.WithLabelValues(repoName, "branch_failed").Inc()
		return
	}

	filesUpdated := 0
	for lang, deps := range missingDeps {
		langConfig, ok := config.Languages[lang]
		if !ok {
			continue
		}

		for _, depFile := range langConfig.DependencyFiles {
			if err := updateDependencyFile(repoFullName, branchName, depFile, lang, deps, langConfig.DefaultVersion); err != nil {
				log.Printf("Failed to update %s: %v", depFile, err)
				continue
			}
			filesUpdated++
		}
	}

	if filesUpdated == 0 {
		log.Printf("No files updated for %s", repoFullName)
		autoFixCounter.WithLabelValues(repoName, "no_changes").Inc()
		return
	}

	var prURL string
	if config.AutoFix.CreatePR {
		pr, err := createPullRequest(repoFullName, branchName, baseBranch)
		if err != nil {
			log.Printf("Failed to create PR: %v", err)
			autoFixCounter.WithLabelValues(repoName, "pr_failed").Inc()
			return
		}
		prURL = pr.HTMLURL
		log.Printf("Created PR for %s: %s", repoFullName, prURL)
	}

	markViolationsAsFixed(repoName, prURL)

	autoFixCounter.WithLabelValues(repoName, "success").Inc()
	log.Printf("Auto-fix completed for %s, PR: %s", repoFullName, prURL)
}

func shortSHA(sha string) string {
	if len(sha) > 7 {
		return sha[:7]
	}
	return sha
}

func createBranch(repoFullName, baseBranch, newBranch string) error {
	branchRef := fmt.Sprintf("refs/heads/%s", baseBranch)
	url := fmt.Sprintf("%s/repos/%s/git/ref/%s", config.Github.APIBaseURL, repoFullName, branchRef)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+config.Github.Token)
	req.Header.Set("Accept", "application/vnd.github.v3+json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("get branch failed: %s - %s", resp.Status, string(body))
	}

	var branch GitHubBranch
	if err := json.NewDecoder(resp.Body).Decode(&branch); err != nil {
		return err
	}

	createURL := fmt.Sprintf("%s/repos/%s/git/refs", config.Github.APIBaseURL, repoFullName)
	createBody := map[string]string{
		"ref": fmt.Sprintf("refs/heads/%s", newBranch),
		"sha": branch.Object.SHA,
	}

	createBodyJSON, _ := json.Marshal(createBody)
	req, err = http.NewRequest("POST", createURL, bytes.NewBuffer(createBodyJSON))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+config.Github.Token)
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("Content-Type", "application/json")

	resp, err = httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("create branch failed: %s - %s", resp.Status, string(body))
	}

	log.Printf("Created branch %s from %s", newBranch, baseBranch)
	return nil
}

func getFileContent(repoFullName, branch, filePath string) (string, string, error) {
	url := fmt.Sprintf("%s/repos/%s/contents/%s?ref=%s", config.Github.APIBaseURL, repoFullName, filePath, branch)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Authorization", "Bearer "+config.Github.Token)
	req.Header.Set("Accept", "application/vnd.github.v3+json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return "", "", nil
	}

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", "", fmt.Errorf("get file failed: %s - %s", resp.Status, string(body))
	}

	var content GitHubContent
	if err := json.NewDecoder(resp.Body).Decode(&content); err != nil {
		return "", "", err
	}

	decoded, err := base64.StdEncoding.DecodeString(content.Content)
	if err != nil {
		return "", "", err
	}

	return string(decoded), content.SHA, nil
}

func updateDependencyFile(repoFullName, branch, filePath, lang string, deps map[string]bool, defaultVersion string) error {
	content, sha, err := getFileContent(repoFullName, branch, filePath)
	if err != nil {
		return err
	}

	newContent := generateUpdatedDependencyFile(content, lang, deps, defaultVersion)

	if newContent == content {
		log.Printf("No changes needed for %s", filePath)
		return nil
	}

	url := fmt.Sprintf("%s/repos/%s/contents/%s", config.Github.APIBaseURL, repoFullName, filePath)

	updateReq := GitHubCreateFileRequest{
		Message: config.AutoFix.CommitMessage,
		Content: base64.StdEncoding.EncodeToString([]byte(newContent)),
		Branch:  branch,
	}
	if sha != "" {
		updateReq.SHA = sha
	}

	reqBody, _ := json.Marshal(updateReq)
	req, err := http.NewRequest("PUT", url, bytes.NewBuffer(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+config.Github.Token)
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("update file failed: %s - %s", resp.Status, string(body))
	}

	log.Printf("Updated %s in branch %s", filePath, branch)
	return nil
}

func generateUpdatedDependencyFile(currentContent, lang string, deps map[string]bool, defaultVersion string) string {
	depList := make([]string, 0, len(deps))
	for dep := range deps {
		depList = append(depList, dep)
	}
	sort.Strings(depList)

	switch lang {
	case "python":
		lines := strings.Split(currentContent, "\n")
		existingDeps := make(map[string]bool)

		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			pkg := strings.SplitN(line, "==", 2)[0]
			pkg = strings.SplitN(pkg, ">=", 2)[0]
			pkg = strings.SplitN(pkg, "<=", 2)[0]
			pkg = strings.SplitN(pkg, "~=", 2)[0]
			pkg = strings.TrimSpace(pkg)
			if pkg != "" {
				existingDeps[pkg] = true
			}
		}

		newContent := currentContent
		if !strings.HasSuffix(newContent, "\n") && newContent != "" {
			newContent += "\n"
		}

		for _, dep := range depList {
			if !existingDeps[dep] {
				newContent += fmt.Sprintf("%s%s\n", dep, defaultVersion)
			}
		}
		return newContent

	case "nodejs":
		var pkgJSON map[string]interface{}
		if currentContent != "" {
			if err := json.Unmarshal([]byte(currentContent), &pkgJSON); err != nil {
				pkgJSON = make(map[string]interface{})
			}
		} else {
			pkgJSON = make(map[string]interface{})
		}

		dependencies, ok := pkgJSON["dependencies"].(map[string]interface{})
		if !ok {
			dependencies = make(map[string]interface{})
			pkgJSON["dependencies"] = dependencies
		}

		for _, dep := range depList {
			if _, exists := dependencies[dep]; !exists {
				dependencies[dep] = defaultVersion
			}
		}

		newContent, _ := json.MarshalIndent(pkgJSON, "", "  ")
		return string(newContent) + "\n"

	case "go":
		lines := strings.Split(currentContent, "\n")
		existingDeps := make(map[string]bool)
		requireSection := -1

		for i, line := range lines {
			if strings.Contains(line, "require (") {
				requireSection = i
			}
			if strings.HasPrefix(strings.TrimSpace(line), "require ") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					existingDeps[parts[1]] = true
				}
			}
		}

		newContent := currentContent
		if !strings.HasSuffix(newContent, "\n") && newContent != "" {
			newContent += "\n"
		}

		for _, dep := range depList {
			if !existingDeps[dep] {
				newContent += fmt.Sprintf("require %s %s\n", dep, defaultVersion)
			}
		}
		return newContent
	}

	return currentContent
}

func createPullRequest(repoFullName, headBranch, baseBranch string) (*GitHubPRResponse, error) {
	url := fmt.Sprintf("%s/repos/%s/pulls", config.Github.APIBaseURL, repoFullName)

	prReq := GitHubCreatePRRequest{
		Title: config.AutoFix.PRTitle,
		Body:  config.AutoFix.PRBody,
		Head:  headBranch,
		Base:  baseBranch,
	}

	reqBody, _ := json.Marshal(prReq)
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+config.Github.Token)
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("create PR failed: %s - %s", resp.Status, string(body))
	}

	var pr GitHubPRResponse
	if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
		return nil, err
	}

	return &pr, nil
}

func markViolationsAsFixed(repoName, prURL string) {
	violationsMu.Lock()
	defer violationsMu.Unlock()

	violations := violationsMap[repoName]
	for i := range violations {
		if !violations[i].Fixed {
			violations[i].Fixed = true
			violations[i].PRURL = prURL
		}
	}
	violationsMap[repoName] = violations
}
