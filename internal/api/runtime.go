package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"scanner-platform/internal/account"
	"scanner-platform/internal/repo"
	"scanner-platform/internal/rules"
	"scanner-platform/internal/taskflow"
)

var runtimeWorkerID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$`)

// NewRuntimeHandler serves the early local task flow and existing API routes.
// Synthetic tasks never start a scan or connect to their displayed targets.
func NewRuntimeHandler(store repo.RuntimeBackend, fallback http.Handler, uiDir string, accounts ...account.Repository) http.Handler {
	return NewRuntimeHandlerWithNodeIssuer(store, fallback, uiDir, nil, accounts...)
}

// NewRuntimeHandlerWithNodeIssuer is the production constructor used when the
// Server has a protected token registry and can issue credentials for an
// explicitly registered node. The default constructor keeps test and local
// compatibility modes issuance-disabled.
func NewRuntimeHandlerWithNodeIssuer(store repo.RuntimeBackend, fallback http.Handler, uiDir string, issuer NodeCredentialIssuer, accounts ...account.Repository) http.Handler {
	var uiFiles http.FileSystem
	if uiDir != "" {
		uiFiles = http.Dir(uiDir)
	}
	return NewRuntimeHandlerWithUI(store, fallback, uiFiles, issuer, accounts...)
}

// NewRuntimeHandlerWithUI serves the web UI from any file system, such as the
// UI embedded in sec-portable; nil serves the API only.
func NewRuntimeHandlerWithUI(store repo.RuntimeBackend, fallback http.Handler, uiFiles http.FileSystem, issuer NodeCredentialIssuer, accounts ...account.Repository) http.Handler {
	mux := http.NewServeMux()
	if fallback == nil {
		fallback = NewScaffoldHandler("sec-server")
	}
	mux.Handle("/api/", fallback)
	if uiFiles != nil {
		files := http.FileServer(uiFiles)
		mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			files.ServeHTTP(w, r)
		}))
	}
	mode := "sqlite"
	if provider, ok := store.(interface{ RuntimeMode() string }); ok && provider.RuntimeMode() != "" {
		mode = provider.RuntimeMode()
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		runtimeJSON(w, http.StatusOK, map[string]string{"state": "alive", "role": "sec-server"})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		runtimeJSON(w, http.StatusOK, map[string]string{"state": "ready", "mode": mode})
	})
	// rule-signatures: bundles are verified when the Updater has trusted keys.
	// engine-validation: activation and Worker runs check engine compatibility.
	capabilities := []string{"database", "task-dispatch", "synthetic-worker", "web-ui", "authentication", "user-management", "asset-registry", "approval-reviews", "schedules", "rule-import", "rule-activation", "rule-signatures", "engine-validation", "nuclei-http-baseline", "trivy-offline", "zap-passive", "bounded-tcp-port-probe", "asset-inventory", "version-matching", "async-reports", "detection-metadata"}
	unavailable := []string{"harbor"}
	if provider, ok := store.(interface{ UnavailableRuntimeCapabilities() []string }); ok {
		blocked := provider.UnavailableRuntimeCapabilities()
		blockedSet := make(map[string]bool, len(blocked))
		for _, item := range blocked {
			blockedSet[item] = true
		}
		filtered := capabilities[:0]
		for _, item := range capabilities {
			if !blockedSet[item] {
				filtered = append(filtered, item)
			}
		}
		capabilities = filtered
		unavailable = append(unavailable, blocked...)
	}
	mux.HandleFunc("GET /api/v1/system/status", func(w http.ResponseWriter, r *http.Request) {
		runtimeJSON(w, http.StatusOK, Status{
			Role: "sec-server", Mode: mode, Phase: "早期开发", State: "RUNNING", Ready: true,
			Enabled: capabilities, Unavailable: unavailable,
		})
	})
	mux.HandleFunc("GET /api/v1/system/capabilities", func(w http.ResponseWriter, r *http.Request) {
		runtimeJSON(w, http.StatusOK, map[string]any{"enabled": capabilities, "unavailable": unavailable})
	})
	ui := func(write bool, handler http.HandlerFunc) http.HandlerFunc {
		if len(accounts) == 0 {
			return handler
		}
		return auth(accounts[0], false, func(w http.ResponseWriter, r *http.Request, u account.User) {
			if write && u.Role != "admin" && u.Role != "security_engineer" {
				bad(w, 403, "forbidden")
				return
			}
			if write && !mutationGuard(w, r) {
				return
			}
			handler(w, r)
		})
	}
	actor := func(r *http.Request) string {
		if len(accounts) > 0 {
			user, _ := accounts[0].Session(r.Context(), sessionToken(r))
			return user.ID
		}
		return "local-test"
	}
	admin := func(handler http.HandlerFunc) http.HandlerFunc {
		return ui(true, func(w http.ResponseWriter, r *http.Request) {
			if len(accounts) > 0 {
				u, _ := accounts[0].Session(r.Context(), sessionToken(r))
				if u.Role != "admin" {
					bad(w, 403, "admin_required")
					return
				}
			}
			handler(w, r)
		})
	}
	adminRead := func(handler http.HandlerFunc) http.HandlerFunc {
		if len(accounts) == 0 {
			return handler
		}
		return auth(accounts[0], true, func(w http.ResponseWriter, r *http.Request, _ account.User) {
			handler(w, r)
		})
	}
	registerProductHandlers(mux, store, ui, admin, adminRead, actor)
	registerReportHandlers(mux, store, ui, actor)
	registerLocalHandlers(mux, store, ui, admin, actor, issuer)
	registerFindingWorkHandlers(mux, store, ui, actor, accounts...)
	registerFindingRetestHandlers(mux, store, ui, actor)
	registerRuleHandlers(mux, store, ui, admin, actor)
	mux.HandleFunc("GET /api/v1/tasks", ui(false, func(w http.ResponseWriter, r *http.Request) {
		if query, paged, ok := parseTaskListQuery(r); paged {
			if !ok {
				bad(w, http.StatusBadRequest, "invalid_task_list_query")
				return
			}
			page, err := store.ListRuntimeTasksPage(r.Context(), query)
			if errors.Is(err, repo.ErrInvalidTaskListQuery) {
				bad(w, http.StatusBadRequest, "invalid_task_list_query")
				return
			}
			if !runtimeStoreError(w, err) {
				runtimeJSON(w, http.StatusOK, TaskPageResponse{Items: page.Items, Total: page.Total, Page: page.Page, PageSize: page.PageSize, StatusCounts: page.StatusCounts})
			}
			return
		}
		archived := r.URL.Query().Get("archived")
		if archived != "" && archived != "true" && archived != "false" && archived != "all" {
			bad(w, http.StatusBadRequest, "invalid_archive_filter")
			return
		}
		items, err := store.ListRuntimeTasks(r.Context())
		if !runtimeStoreError(w, err) {
			filtered := make([]taskflow.Task, 0, len(items))
			for _, item := range items {
				if archived == "" || archived == "all" || item.Archived == (archived == "true") {
					filtered = append(filtered, item)
				}
			}
			runtimeJSON(w, http.StatusOK, ListResponse[taskflow.Task]{Items: filtered, Total: len(filtered)})
		}
	}))
	mux.HandleFunc("POST /api/v1/tasks", ui(true, func(w http.ResponseWriter, r *http.Request) {
		var body taskflow.TaskInput
		if !runtimeDecode(w, r, &body) {
			return
		}
		var task taskflow.Task
		var err error
		if body.Synthetic && body.Engine == "" && body.Scheme == "" && body.InputPath == "" && body.InputKind == "" && len(body.TimeWindows) == 0 && len(body.Targets) == 0 && len(accounts) == 0 {
			task, err = store.CreateSyntheticTask(r.Context())
		} else {
			task, err = store.CreateLocalTask(r.Context(), body, actor(r))
		}
		if !runtimeStoreError(w, err) {
			runtimeJSON(w, http.StatusCreated, task)
		}
	}))
	mux.HandleFunc("GET /api/v1/findings", ui(false, func(w http.ResponseWriter, r *http.Request) {
		if query, paged, ok := parseFindingListQuery(r); paged {
			if !ok {
				bad(w, http.StatusBadRequest, "invalid_finding_list_query")
				return
			}
			page, err := store.ListRuntimeFindingsPage(r.Context(), query)
			if errors.Is(err, repo.ErrInvalidFindingListQuery) {
				bad(w, http.StatusBadRequest, "invalid_finding_list_query")
				return
			}
			if !runtimeStoreError(w, err) {
				runtimeJSON(w, http.StatusOK, FindingPageResponse{Items: page.Items, Total: page.Total, Page: page.Page, PageSize: page.PageSize, Counts: page.Counts})
			}
			return
		}
		items, err := store.ListRuntimeFindings(r.Context())
		if !runtimeStoreError(w, err) {
			runtimeJSON(w, http.StatusOK, ListResponse[taskflow.Finding]{Items: items, Total: len(items)})
		}
	}))
	mux.HandleFunc("POST /api/v1/worker/claim", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			WorkerID         string `json:"workerId"`
			LocalRuleVersion string `json:"localRuleVersion"`
			RulesReady       *bool  `json:"rulesReady"`
		}
		if !runtimeDecode(w, r, &body) {
			return
		}
		if nodeID := AuthenticatedNodeID(r); nodeID != "" && body.WorkerID != nodeID {
			bad(w, http.StatusUnauthorized, "node_identity_mismatch")
			return
		}
		if !runtimeWorkerID.MatchString(body.WorkerID) {
			runtimeJSON(w, http.StatusBadRequest, APIError{Error: "invalid_worker", Message: "Worker ID 格式无效"})
			return
		}
		if len(body.LocalRuleVersion) > 200 || body.LocalRuleVersion != "" && !rules.ValidateVersion(body.LocalRuleVersion) {
			bad(w, http.StatusBadRequest, "invalid_rule_version")
			return
		}
		if body.RulesReady != nil && ((!*body.RulesReady && body.LocalRuleVersion != "") || (*body.RulesReady && body.LocalRuleVersion == "")) {
			bad(w, http.StatusBadRequest, "invalid_rule_readiness")
			return
		}
		if body.RulesReady != nil {
			status := "ONLINE"
			if !*body.RulesReady {
				status = taskflow.NodeStatusWaitingForRules
			}
			if runtimeStoreError(w, store.TouchNodeState(r.Context(), body.WorkerID, "worker", "", body.LocalRuleVersion, status)) {
				return
			}
		} else if runtimeStoreError(w, store.TouchNode(r.Context(), body.WorkerID, "worker", "")) {
			return
		}
		var task *taskflow.Task
		var err error
		if body.RulesReady != nil {
			task, err = store.ClaimRuntimeTaskWithRules(r.Context(), body.WorkerID, body.LocalRuleVersion, *body.RulesReady)
		} else {
			task, err = store.ClaimRuntimeTask(r.Context(), body.WorkerID)
		}
		if runtimeStoreError(w, err) {
			return
		}
		if task == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if runtimeStoreError(w, store.TouchNode(r.Context(), body.WorkerID, "worker", task.ID)) {
			return
		}
		runtimeJSON(w, http.StatusOK, task)
	})
	mux.HandleFunc("POST /api/v1/worker/report", func(w http.ResponseWriter, r *http.Request) {
		var report taskflow.Report
		if !runtimeDecodeLimit(w, r, &report, taskflow.MaxReportBytes) {
			return
		}
		if nodeID := AuthenticatedNodeID(r); nodeID != "" && report.WorkerID != nodeID {
			bad(w, http.StatusUnauthorized, "node_identity_mismatch")
			return
		}
		// Detach from the client connection: a Worker timeout must not roll back a
		// nearly finished result transaction that the retry would redo from scratch.
		reportCtx, cancelReport := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Minute)
		defer cancelReport()
		if !runtimeStoreError(w, store.CompleteRuntimeTask(reportCtx, report)) {
			if runtimeStoreError(w, store.TouchNode(reportCtx, report.WorkerID, "worker", "")) {
				return
			}
			runtimeJSON(w, http.StatusOK, map[string]string{"state": "completed"})
		}
	})
	mux.HandleFunc("POST /api/v1/worker/renew", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			TaskID            string `json:"taskId"`
			WorkerID          string `json:"workerId"`
			PinnedRuleVersion string `json:"pinnedRuleVersion"`
		}
		if !runtimeDecode(w, r, &body) {
			return
		}
		if nodeID := AuthenticatedNodeID(r); nodeID != "" && body.WorkerID != nodeID {
			bad(w, http.StatusUnauthorized, "node_identity_mismatch")
			return
		}
		if !runtimeWorkerID.MatchString(body.WorkerID) || body.TaskID == "" || len(body.TaskID) > 128 || body.PinnedRuleVersion == "" || len(body.PinnedRuleVersion) > 200 {
			bad(w, http.StatusBadRequest, "invalid_lease")
			return
		}
		expires, err := store.RenewChunkLease(r.Context(), body.TaskID, body.WorkerID, body.PinnedRuleVersion)
		if runtimeStoreError(w, err) {
			return
		}
		runtimeJSON(w, http.StatusOK, map[string]any{"taskId": body.TaskID, "workerId": body.WorkerID, "pinnedRuleVersion": body.PinnedRuleVersion, "leaseExpiresAt": expires})
	})
	return withRequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		started := time.Now()
		mux.ServeHTTP(w, r)
		if elapsed := time.Since(started); elapsed >= slowRequestThreshold {
			// Method, route and duration only: no query, headers or bodies, so nothing sensitive is logged.
			slog.Warn("slow request", "method", r.Method, "path", r.URL.Path, "duration", elapsed.Round(time.Millisecond))
		}
	}))
}

const slowRequestThreshold = 2 * time.Second

func runtimeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Request-ID", responseRequestID(w))
	if err, ok := value.(APIError); ok {
		value = normalizeAPIError(w, err)
	} else if err, ok := value.(*APIError); ok && err != nil {
		copy := normalizeAPIError(w, *err)
		value = copy
	}
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func runtimeDecode(w http.ResponseWriter, r *http.Request, value any) bool {
	return runtimeDecodeLimit(w, r, value, 64<<10)
}
func runtimeDecodeLimit(w http.ResponseWriter, r *http.Request, value any, limit int64) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		runtimeJSON(w, http.StatusBadRequest, APIError{Error: "invalid_json", Message: "请求格式无效"})
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		runtimeJSON(w, http.StatusBadRequest, APIError{Error: "invalid_json", Message: "请求只能包含一个 JSON 对象"})
		return false
	}
	return true
}

func runtimeStoreError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, repo.ErrInvalidTask) {
		runtimeJSON(w, 400, APIError{Error: "invalid_input", Message: err.Error()})
		return true
	}
	if errors.Is(err, repo.ErrTaskConflict) {
		runtimeJSON(w, http.StatusConflict, APIError{Error: "task_conflict", Message: "任务或结果与领取记录不一致"})
		return true
	}
	if errors.Is(err, repo.ErrTaskLease) {
		runtimeJSON(w, http.StatusConflict, APIError{Error: "lease_conflict", Message: "任务租约已失效或绑定不一致"})
		return true
	}
	if errors.Is(err, repo.ErrTaskNotFound) {
		runtimeJSON(w, http.StatusNotFound, APIError{Error: "task_not_found", Message: "扫描任务不存在"})
		return true
	}
	if errors.Is(err, repo.ErrTaskNotTerminal) {
		runtimeJSON(w, http.StatusConflict, APIError{Error: "task_not_terminal", Message: "只能归档或删除已结束的任务"})
		return true
	}
	if errors.Is(err, repo.ErrTaskHasFindings) {
		runtimeJSON(w, http.StatusConflict, APIError{Error: "task_has_findings", Message: "任务存在关联发现项，请归档以保留扫描记录"})
		return true
	}
	if errors.Is(err, repo.ErrTaskNotPausable) || errors.Is(err, repo.ErrTaskNotResumable) {
		runtimeJSON(w, http.StatusConflict, APIError{Error: "task_state_conflict", Message: "任务当前状态不支持暂停或恢复"})
		return true
	}
	if errors.Is(err, repo.ErrNodeRevoked) {
		runtimeJSON(w, http.StatusForbidden, APIError{Error: "node_revoked", Message: "节点已吊销"})
		return true
	}
	if errors.Is(err, repo.ErrBackendCapability) {
		runtimeJSON(w, http.StatusServiceUnavailable, APIError{Error: "backend_capability_unavailable", Message: "当前存储后端尚未实现此功能"})
		return true
	}
	slog.Error("task database operation failed", "error", err)
	runtimeJSON(w, http.StatusInternalServerError, APIError{Error: "database_error", Message: "数据库操作失败"})
	return true
}
