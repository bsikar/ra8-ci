// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testNode          = "pve1"
	testPool          = "ra8-tf-lab"
	testStorage       = "ra8-tf-lab"
	testBridge        = "vmbr19"
	testTemplateVMID  = 9001
	testTemplateID    = "9001"
	testTemplateName  = "ra8-lab-debian-template"
	testDigest        = "0123456789abcdef0123456789abcdef01234567"
	testDigestOther   = "fedcba9876543210fedcba9876543210fedcba98"
	testVMID          = 9020
	testInstanceID    = "9020"
	testVMName        = "ra8-lab-ci-9020"
	testResID         = "11111111-1111-1111-1111-111111111111"
	testCreateOpID    = "22222222-2222-2222-2222-222222222222"
	testActionOpID    = "33333333-3333-3333-3333-333333333333"
	testEvidenceID    = "44444444-4444-4444-4444-444444444444"
	testApprovalID    = "55555555-5555-5555-5555-555555555555"
	testRunID         = "0123456789abcdef"
	testAPITokenValue = "ci@pve!runner=01234567-89ab-cdef-0123-456789abcdef"
)

func testIdentity() Identity {
	return Identity{
		InstanceID:          testInstanceID,
		Location:            testNode,
		Scope:               testPool,
		Storage:             testStorage,
		Name:                testVMName,
		ReservationID:       testResID,
		CreationOperationID: testCreateOpID,
		RunID:               testRunID,
	}
}

func writeJSONEnvelope(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func newTestClientWithHandler(t *testing.T, handler http.Handler) (*Client, string, string) {
	t.Helper()
	caPEM, _, leafTLS := generateTestCAPair(t)
	tmp := t.TempDir()
	caFile := filepath.Join(tmp, "ca.pem")
	tokFile := filepath.Join(tmp, "token")
	if err := writePrivateBytes(caFile, caPEM); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateBytes(tokFile, []byte(testAPITokenValue)); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{leafTLS},
		MinVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	client, err := New(Config{
		Endpoint:         srv.URL,
		CAFile:           caFile,
		TokenFile:        tokFile,
		Node:             testNode,
		Pool:             testPool,
		Storage:          testStorage,
		AllowedVMIDs:     []int{9020, 9022},
		TemplateVMIDs:    []int{testTemplateVMID},
		Bridges:          []string{testBridge},
		RequestTimeout:   2 * time.Second,
		OperationTimeout: 10 * time.Second,
		TaskPollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("New client failed: %v", err)
	}
	return client, caFile, tokFile
}

func TestNewConfigValidation(t *testing.T) {
	caPEM, _, _ := generateTestCAPair(t)
	tmp := t.TempDir()
	caFile := filepath.Join(tmp, "ca.pem")
	tokFile := filepath.Join(tmp, "token")
	if err := writePrivateBytes(caFile, caPEM); err != nil {
		t.Fatal(err)
	}
	if err := writePrivateBytes(tokFile, []byte(testAPITokenValue)); err != nil {
		t.Fatal(err)
	}
	base := Config{
		Endpoint:      "https://127.0.0.1:8006",
		CAFile:        caFile,
		TokenFile:     tokFile,
		Node:          testNode,
		Pool:          testPool,
		Storage:       testStorage,
		AllowedVMIDs:  []int{9020},
		TemplateVMIDs: []int{testTemplateVMID},
		Bridges:       []string{testBridge},
	}
	if c, err := New(base); err != nil || c.pollInterval != 500*time.Millisecond {
		t.Fatalf("valid default New failed: c=%v err=%v", c, err)
	}

	mutate := func(fn func(*Config)) Config {
		c := base
		fn(&c)
		return c
	}
	for name, cfg := range map[string]Config{
		"http scheme":        mutate(func(c *Config) { c.Endpoint = "http://127.0.0.1:8006" }),
		"path in endpoint":   mutate(func(c *Config) { c.Endpoint = "https://127.0.0.1:8006/api" }),
		"personal endpoint":  mutate(func(c *Config) { c.Endpoint = "https://pve.tailnet.ts.net:8006" }),
		"control pool":       mutate(func(c *Config) { c.Pool = "ra8ci-control" }),
		"empty allowed IDs":  mutate(func(c *Config) { c.AllowedVMIDs = nil }),
		"empty template IDs": mutate(func(c *Config) { c.TemplateVMIDs = nil }),
		"overlapping IDs":    mutate(func(c *Config) { c.TemplateVMIDs = []int{9020} }),
		"vmbr0 bridge":       mutate(func(c *Config) { c.Bridges = []string{"vmbr0"} }),
		"both token sources": mutate(func(c *Config) { c.TokenEnv = "RA8_CI_PROXMOX_API_TOKEN" }),
		"no token source":    mutate(func(c *Config) { c.TokenFile = "" }),
		"missing CA":         mutate(func(c *Config) { c.CAFile = filepath.Join(tmp, "absent.pem") }),
		"invalid CA": mutate(func(c *Config) {
			badCA := filepath.Join(tmp, "bad-ca.pem")
			_ = os.WriteFile(badCA, []byte("not-a-cert"), 0o600)
			c.CAFile = badCA
		}),
		"request timeout too large": mutate(func(c *Config) { c.RequestTimeout = 31 * time.Second }),
		"op < request timeout": mutate(func(c *Config) {
			c.RequestTimeout = 5 * time.Second
			c.OperationTimeout = 4 * time.Second
		}),
	} {
		if _, err := New(cfg); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: got %v, want ErrInvalid", name, err)
		}
	}
}

func TestRequestErrorsAndClusterQueries(t *testing.T) {
	ctx := context.Background()

	t.Run("HTTP status and envelope errors", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/api2/json/unauth", func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "PVEAPIToken="+testAPITokenValue {
				t.Errorf("missing auth header: %q", r.Header.Get("Authorization"))
			}
			w.WriteHeader(http.StatusUnauthorized)
		})
		mux.HandleFunc("/api2/json/forbidden", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		})
		mux.HandleFunc("/api2/json/missing", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		})
		mux.HandleFunc("/api2/json/boom", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		mux.HandleFunc("/api2/json/text", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("hi"))
		})
		mux.HandleFunc("/api2/json/errors", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{},"errors":{"name":"bad"}}`))
		})
		mux.HandleFunc("/api2/json/trailing", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{}}{}`))
		})
		mux.HandleFunc("/api2/json/null", func(w http.ResponseWriter, _ *http.Request) {
			writeJSONEnvelope(w, http.StatusOK, nil)
		})

		c, _, _ := newTestClientWithHandler(t, mux)
		var out any
		for path, want := range map[string]error{
			"/unauth":    ErrDenied,
			"/forbidden": ErrDenied,
			"/missing":   ErrNotFound,
			"/boom":      ErrUnavailable,
			"/text":      ErrProtocol,
			"/errors":    ErrProtocol,
			"/trailing":  ErrProtocol,
			"/null":      ErrProtocol,
		} {
			_, err := c.request(ctx, http.MethodGet, path, nil, &out)
			if !errors.Is(err, want) {
				t.Fatalf("request(%s) = %v, want %v", path, err, want)
			}
		}
		if _, err := c.request(ctx, http.MethodGet, "/null", nil, nil); err != nil {
			t.Fatalf("nil out ignored payload error: %v", err)
		}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := c.request(cancelled, http.MethodGet, "/null", nil, nil); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("cancelled request = %v, want ErrUnavailable", err)
		}
	})

	t.Run("List GetTemplate NetworkPresent OccupiedInstances", func(t *testing.T) {
		mux := http.NewServeMux()
		resources := []map[string]any{
			{"vmid": 100, "type": "qemu", "node": testNode, "pool": "other", "name": "infra", "status": "running", "template": 0},
			{"vmid": 9022, "type": "qemu", "node": testNode, "pool": testPool, "name": "ra8-lab-ci-9022", "status": "stopped", "template": false},
			{"vmid": testVMID, "type": "qemu", "node": testNode, "pool": testPool, "name": testVMName, "status": "running", "template": 0},
			{"vmid": testTemplateVMID, "type": "qemu", "node": testNode, "pool": testPool, "name": testTemplateName, "status": "stopped", "template": 1},
		}
		mux.HandleFunc("/api2/json/cluster/resources", func(w http.ResponseWriter, _ *http.Request) {
			writeJSONEnvelope(w, http.StatusOK, resources)
		})
		mux.HandleFunc("/api2/json/nodes/pve1/qemu/9001/config", func(w http.ResponseWriter, _ *http.Request) {
			writeJSONEnvelope(w, http.StatusOK, map[string]any{
				"name": testTemplateName, "digest": testDigest, "template": 1,
			})
		})
		mux.HandleFunc("/api2/json/nodes/pve1/network", func(w http.ResponseWriter, _ *http.Request) {
			writeJSONEnvelope(w, http.StatusOK, []map[string]any{
				{"iface": testBridge, "type": "bridge", "active": 1},
			})
		})

		c, _, _ := newTestClientWithHandler(t, mux)
		vms, err := c.List(ctx)
		if err != nil || len(vms) != 2 || vms[0].Identity.InstanceID != "9020" || vms[1].Identity.InstanceID != "9022" {
			t.Fatalf("List = %+v, err=%v", vms, err)
		}
		tmpl, err := c.GetTemplate(ctx, testTemplateID)
		if err != nil || tmpl.ConfigDigest != testDigest || !tmpl.Template {
			t.Fatalf("GetTemplate = %+v, err=%v", tmpl, err)
		}
		present, err := c.NetworkPresent(ctx, testBridge)
		if err != nil || !present {
			t.Fatalf("NetworkPresent = %v, err=%v", present, err)
		}
		occupied, err := c.OccupiedInstances(ctx)
		if err != nil || !slices.Equal(occupied, []string{"100", "9001", "9020", "9022"}) {
			t.Fatalf("OccupiedInstances = %v, err=%v", occupied, err)
		}

		var nilClient *Client
		if _, err := nilClient.GetTemplate(ctx, testTemplateID); !errors.Is(err, ErrInvalid) {
			t.Fatal("nil client GetTemplate accepted")
		}
		if _, err := c.GetTemplate(ctx, "9099"); !errors.Is(err, ErrInvalid) {
			t.Fatal("unallowed template accepted")
		}
		if _, err := nilClient.NetworkPresent(ctx, testBridge); !errors.Is(err, ErrInvalid) {
			t.Fatal("nil client NetworkPresent accepted")
		}
		if _, err := c.NetworkPresent(ctx, "vmbr0"); !errors.Is(err, ErrInvalid) {
			t.Fatal("unallowed bridge accepted")
		}
		if _, err := nilClient.OccupiedInstances(ctx); !errors.Is(err, ErrInvalid) {
			t.Fatal("nil client OccupiedInstances accepted")
		}

		// Conflict cases in List
		resources[1]["pool"] = "wrong-pool"
		if _, err := c.List(ctx); !errors.Is(err, ErrConflict) {
			t.Fatalf("wrong pool List = %v", err)
		}
		resources[1]["pool"] = testPool
		resources[1]["node"] = "pve2"
		if _, err := c.List(ctx); !errors.Is(err, ErrConflict) {
			t.Fatalf("wrong node List = %v", err)
		}
		resources[1]["node"] = testNode
		resources[1]["template"] = 1
		if _, err := c.List(ctx); !errors.Is(err, ErrConflict) {
			t.Fatalf("template as allowed VM List = %v", err)
		}
	})
}

func TestGetInspectAndClearProtection(t *testing.T) {
	ctx := context.Background()
	id := testIdentity()

	var (
		mu          sync.Mutex
		status      = "stopped"
		description = identityMarker(id)
		protected   = 1
		lock        = ""
		net0        = "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr19"
		clearLeaves = false
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/cluster/resources", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		writeJSONEnvelope(w, http.StatusOK, []map[string]any{{
			"vmid": testVMID, "type": "qemu", "node": testNode, "pool": testPool,
			"name": testVMName, "status": status, "template": 0,
		}})
	})
	mux.HandleFunc("/api2/json/nodes/pve1/qemu/9020/config", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPut {
			if err := r.ParseForm(); err == nil && r.Form.Get("delete") == "protection" && !clearLeaves {
				protected = 0
			}
			writeJSONEnvelope(w, http.StatusOK, map[string]any{})
			return
		}
		cfg := map[string]any{
			"name": testVMName, "description": description, "digest": testDigest,
			"protection": protected, "template": 0, "scsi0": "ra8-tf-lab:vm-9020-disk-0", "net0": net0,
		}
		if lock != "" {
			cfg["lock"] = lock
		}
		writeJSONEnvelope(w, http.StatusOK, cfg)
	})
	mux.HandleFunc("/api2/json/nodes/pve1/qemu/9020/status/current", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		writeJSONEnvelope(w, http.StatusOK, map[string]any{"vmid": testVMID, "status": status})
	})

	c, _, _ := newTestClientWithHandler(t, mux)

	// Clear protection succeeds when protected=1 -> puts delete=protection -> verifies 0
	if err := c.ClearInheritedProtection(ctx, id); err != nil {
		t.Fatalf("ClearInheritedProtection failed: %v", err)
	}
	// Already unprotected is a no-op
	if err := c.ClearInheritedProtection(ctx, id); err != nil {
		t.Fatalf("second ClearInheritedProtection failed: %v", err)
	}
	// Remains protected -> verification error
	mu.Lock()
	protected = 1
	clearLeaves = true
	mu.Unlock()
	if err := c.ClearInheritedProtection(ctx, id); err == nil || !strings.Contains(err.Error(), "remains enabled") {
		t.Fatalf("expected verification failure, got %v", err)
	}
	mu.Lock()
	protected = 0
	clearLeaves = false
	mu.Unlock()

	// Guardrails in ClearInheritedProtection
	badVMID := id
	badVMID.InstanceID = "9005"
	if err := c.ClearInheritedProtection(ctx, badVMID); err == nil {
		t.Fatal("accepted VMID outside 9020-9039")
	}
	badPool := id
	badPool.Scope = "other"
	if err := c.ClearInheritedProtection(ctx, badPool); err == nil {
		t.Fatal("accepted non-lab pool")
	}
	badRun := id
	badRun.RunID = "short"
	if err := c.ClearInheritedProtection(ctx, badRun); err == nil {
		t.Fatal("accepted bad run marker")
	}

	// inspect failures
	mu.Lock()
	net0 = "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0"
	mu.Unlock()
	if _, err := c.Get(ctx, id); !errors.Is(err, ErrConflict) {
		t.Fatalf("unreviewed bridge accepted: %v", err)
	}
	mu.Lock()
	net0 = "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr19"
	description = "wrong-marker"
	mu.Unlock()
	if _, err := c.Get(ctx, id); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong marker accepted: %v", err)
	}
	mu.Lock()
	description = identityMarker(id)
	lock = "clone"
	mu.Unlock()
	if vm, err := c.Get(ctx, id); err != nil || !vm.Locked || vm.Lock != "clone" {
		t.Fatalf("locked VM Get = %+v, err=%v", vm, err)
	}
	if err := c.ClearInheritedProtection(ctx, id); err == nil {
		t.Fatal("cleared protection on locked VM")
	}
	mu.Lock()
	lock = ""
	status = "running"
	mu.Unlock()
	if err := c.ClearInheritedProtection(ctx, id); err == nil {
		t.Fatal("cleared protection on running VM")
	}
}

type fakeCluster struct {
	mu           sync.Mutex
	exists       bool
	status       string
	lock         string
	protected    int
	taskPolls    int
	taskFailExit string
	tplDigest    string
}

func (f *fakeCluster) handler(t *testing.T, id Identity) http.Handler {
	t.Helper()
	cloneUPID := fmt.Sprintf("UPID:%s:0001:0002:0003:qmclone:%s:root@pam:", testNode, id.InstanceID)
	startUPID := fmt.Sprintf("UPID:%s:0001:0002:0004:qmstart:%s:root@pam:", testNode, id.InstanceID)
	stopUPID := fmt.Sprintf("UPID:%s:0001:0002:0005:qmstop:%s:root@pam:", testNode, id.InstanceID)
	destroyUPID := fmt.Sprintf("UPID:%s:0001:0002:0006:qmdestroy:%s:root@pam:", testNode, id.InstanceID)

	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/cluster/resources", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		entries := []map[string]any{{
			"vmid": testTemplateVMID, "type": "qemu", "node": testNode, "pool": testPool,
			"name": testTemplateName, "status": "stopped", "template": 1,
		}}
		if f.exists {
			entries = append(entries, map[string]any{
				"vmid": testVMID, "type": "qemu", "node": testNode, "pool": testPool,
				"name": id.Name, "status": f.status, "template": 0,
			})
		}
		writeJSONEnvelope(w, http.StatusOK, entries)
	})
	mux.HandleFunc("/api2/json/nodes/pve1/qemu/9001/config", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		writeJSONEnvelope(w, http.StatusOK, map[string]any{
			"name": testTemplateName, "digest": f.tplDigest, "template": 1,
			"scsi0": "ra8-tf-lab:base-9001-disk-0", "net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr19",
		})
	})
	mux.HandleFunc("/api2/json/nodes/pve1/qemu/9001/clone", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		_ = r.ParseForm()
		if r.Form.Get("full") != "1" || r.Form.Get("storage") != testStorage {
			t.Errorf("unexpected clone form: %v", r.Form)
		}
		f.exists = true
		f.status = "stopped"
		writeJSONEnvelope(w, http.StatusOK, cloneUPID)
	})
	mux.HandleFunc("/api2/json/nodes/pve1/qemu/9020/config", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		cfg := map[string]any{
			"name": id.Name, "description": identityMarker(id), "digest": testDigest,
			"protection": f.protected, "template": 0,
			"scsi0": "ra8-tf-lab:vm-9020-disk-0", "net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr19",
		}
		if f.lock != "" {
			cfg["lock"] = f.lock
		}
		writeJSONEnvelope(w, http.StatusOK, cfg)
	})
	mux.HandleFunc("/api2/json/nodes/pve1/qemu/9020/status/current", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		writeJSONEnvelope(w, http.StatusOK, map[string]any{"vmid": testVMID, "status": f.status})
	})
	mux.HandleFunc("/api2/json/nodes/pve1/qemu/9020/status/start", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.status = "running"
		writeJSONEnvelope(w, http.StatusOK, startUPID)
	})
	mux.HandleFunc("/api2/json/nodes/pve1/qemu/9020/status/stop", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.status = "stopped"
		writeJSONEnvelope(w, http.StatusOK, stopUPID)
	})
	mux.HandleFunc("/api2/json/nodes/pve1/qemu/9020", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.RawQuery != "purge=0&destroy-unreferenced-disks=0" {
			t.Errorf("unexpected delete query: %q", r.URL.RawQuery)
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		f.exists = false
		writeJSONEnvelope(w, http.StatusOK, destroyUPID)
	})
	handleTask := func(upid, kind string) {
		mux.HandleFunc("/api2/json/nodes/pve1/tasks/"+upid+"/status", func(w http.ResponseWriter, _ *http.Request) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.taskPolls++
			if f.taskPolls == 1 {
				writeJSONEnvelope(w, http.StatusOK, map[string]any{
					"upid": upid, "node": testNode, "id": "9020", "type": kind, "status": "running",
				})
				return
			}
			exitStatus := "OK"
			if f.taskFailExit != "" {
				exitStatus = f.taskFailExit
			}
			writeJSONEnvelope(w, http.StatusOK, map[string]any{
				"upid": upid, "node": testNode, "id": "9020", "type": kind, "status": "stopped", "exitstatus": exitStatus,
			})
		})
	}
	handleTask(cloneUPID, "qmclone")
	handleTask(startUPID, "qmstart")
	handleTask(stopUPID, "qmstop")
	handleTask(destroyUPID, "qmdestroy")
	return mux
}

func TestFullVMLifecycleAndReconcile(t *testing.T) {
	ctx := context.Background()
	id := testIdentity()
	cluster := &fakeCluster{tplDigest: testDigest}
	c, _, _ := newTestClientWithHandler(t, cluster.handler(t, id))

	spec := CloneSpec{
		Target: id, TemplateID: testTemplateID,
		TemplateName: testTemplateName, TemplateDigest: testDigest,
	}

	// Mismatched operation / digest refusals before mutation
	if _, err := c.Clone(ctx, Action{ID: testActionOpID}, spec); !errors.Is(err, ErrInvalid) {
		t.Fatalf("mismatched clone action ID = %v", err)
	}
	badSpec := spec
	badSpec.TemplateDigest = testDigestOther
	if _, err := c.Clone(ctx, Action{ID: testCreateOpID}, badSpec); !errors.Is(err, ErrConflict) {
		t.Fatalf("mismatched template digest = %v", err)
	}

	// Full Clone -> Start -> Stop -> Destroy lifecycle
	res, err := c.Clone(ctx, Action{ID: testCreateOpID}, spec)
	if err != nil || res.VM == nil || res.AlreadySatisfied || res.ProviderTaskID == "" {
		t.Fatalf("Clone = %+v, err=%v", res, err)
	}
	// Idempotent Clone & Reconcile without UPID observe existing VM
	res, err = c.Clone(ctx, Action{ID: testCreateOpID}, spec)
	if err != nil || !res.AlreadySatisfied {
		t.Fatalf("idempotent Clone = %+v, err=%v", res, err)
	}
	res, err = c.Reconcile(ctx, testCreateOpID, id, "clone", "")
	if err != nil || !res.AlreadySatisfied {
		t.Fatalf("Reconcile(clone without UPID) = %+v, err=%v", res, err)
	}

	// Start and idempotent Start
	cluster.mu.Lock()
	cluster.taskPolls = 0
	cluster.mu.Unlock()
	res, err = c.Start(ctx, Action{ID: testActionOpID}, id)
	if err != nil || res.VM.Status != "running" || res.AlreadySatisfied {
		t.Fatalf("Start = %+v, err=%v", res, err)
	}
	res, err = c.Start(ctx, Action{ID: testActionOpID}, id)
	if err != nil || !res.AlreadySatisfied {
		t.Fatalf("idempotent Start = %+v, err=%v", res, err)
	}

	// Stale idle proof refused on Stop/Destroy
	staleProof := IdleProof{
		InstanceID: testInstanceID, ReservationID: testResID, EvidenceID: testEvidenceID,
		ObservedAt: time.Now().Add(-time.Minute), Drained: true, NoActiveJob: true,
	}
	if _, err := c.Stop(ctx, Action{ID: testActionOpID}, id, staleProof); !errors.Is(err, ErrInvalid) {
		t.Fatalf("stale Stop = %v", err)
	}

	// Stop and idempotent Stop
	freshProof := staleProof
	freshProof.ObservedAt = time.Now()
	cluster.mu.Lock()
	cluster.taskPolls = 0
	cluster.mu.Unlock()
	res, err = c.Stop(ctx, Action{ID: testActionOpID}, id, freshProof)
	if err != nil || res.VM.Status != "stopped" || res.AlreadySatisfied {
		t.Fatalf("Stop = %+v, err=%v", res, err)
	}
	res, err = c.Stop(ctx, Action{ID: testActionOpID}, id, freshProof)
	if err != nil || !res.AlreadySatisfied {
		t.Fatalf("idempotent Stop = %+v, err=%v", res, err)
	}

	// Destroy safety checks (protected / digest mismatch) then clean Destroy
	dProof := DestroyProof{
		IdleProof:            freshProof,
		ApprovalID:           testApprovalID,
		ExpectedConfigDigest: testDigest,
		RunnerDeregistered:   true,
		StateReconciled:      true,
	}
	cluster.mu.Lock()
	cluster.protected = 1
	cluster.mu.Unlock()
	if _, err := c.Destroy(ctx, Action{ID: testActionOpID}, id, dProof); !errors.Is(err, ErrConflict) {
		t.Fatalf("protected Destroy = %v", err)
	}
	cluster.mu.Lock()
	cluster.protected = 0
	cluster.mu.Unlock()
	badDProof := dProof
	badDProof.ExpectedConfigDigest = testDigestOther
	if _, err := c.Destroy(ctx, Action{ID: testActionOpID}, id, badDProof); !errors.Is(err, ErrConflict) {
		t.Fatalf("digest mismatch Destroy = %v", err)
	}

	cluster.mu.Lock()
	cluster.taskPolls = 0
	cluster.mu.Unlock()
	res, err = c.Destroy(ctx, Action{ID: testActionOpID}, id, dProof)
	if err != nil || res.ProviderTaskID == "" {
		t.Fatalf("Destroy = %+v, err=%v", res, err)
	}

	// Reconcile with valid destroy UPID and missing start UPID / failed task
	cluster.mu.Lock()
	cluster.taskPolls = 0
	cluster.mu.Unlock()
	destroyUPID := fmt.Sprintf("UPID:%s:0001:0002:0006:qmdestroy:%s:root@pam:", testNode, id.InstanceID)
	if res, err := c.Reconcile(ctx, testActionOpID, id, "destroy", destroyUPID); err != nil || res.ProviderTaskID != destroyUPID {
		t.Fatalf("Reconcile(destroy) = %+v, err=%v", res, err)
	}
	var unknown *UnknownOutcomeError
	if _, err := c.Reconcile(ctx, testActionOpID, id, "start", ""); !errors.As(err, &unknown) {
		t.Fatalf("Reconcile(start without UPID) = %v", err)
	}
	cluster.mu.Lock()
	cluster.taskPolls = 0
	cluster.taskFailExit = "command failed"
	cluster.mu.Unlock()
	if _, err := c.Reconcile(ctx, testActionOpID, id, "destroy", destroyUPID); !errors.As(err, &unknown) {
		t.Fatalf("Reconcile(failed task) = %v", err)
	}
}

func TestLifecycleProtocolAndConflictEdges(t *testing.T) {
	ctx := context.Background()
	id := testIdentity()

	t.Run("resources duplicate and inspect conflicts", func(t *testing.T) {
		var (
			mu          sync.Mutex
			dupResource bool
			resNode     = testNode
			resPool     = testPool
			resName     = testVMName
			resTemplate any
			cfgName         = testVMName
			cfgDigest       = testDigest
			cfgTemplate     = 0
			net0        any = "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr19"
			curStatus       = "stopped"
			vmidMissing bool
		)
		resTemplate = 0

		mux := http.NewServeMux()
		mux.HandleFunc("/api2/json/cluster/resources", func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if vmidMissing {
				writeJSONEnvelope(w, http.StatusOK, []map[string]any{})
				return
			}
			item := map[string]any{
				"vmid": testVMID, "type": "qemu", "node": resNode, "pool": resPool,
				"name": resName, "status": "stopped", "template": resTemplate,
			}
			entries := []map[string]any{item}
			if dupResource {
				entries = append(entries, item)
			}
			writeJSONEnvelope(w, http.StatusOK, entries)
		})
		mux.HandleFunc("/api2/json/nodes/pve1/qemu/9020/config", func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			writeJSONEnvelope(w, http.StatusOK, map[string]any{
				"name": cfgName, "description": identityMarker(id), "digest": cfgDigest,
				"protection": 0, "template": cfgTemplate, "scsi0": "ra8-tf-lab:vm-9020-disk-0", "net0": net0,
			})
		})
		mux.HandleFunc("/api2/json/nodes/pve1/qemu/9020/status/current", func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			writeJSONEnvelope(w, http.StatusOK, map[string]any{"vmid": testVMID, "status": curStatus})
		})

		c, _, _ := newTestClientWithHandler(t, mux)

		badID := id
		badID.InstanceID = "9099"
		if _, err := c.Get(ctx, badID); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid identity Get = %v", err)
		}

		mu.Lock()
		dupResource = true
		mu.Unlock()
		if _, err := c.Get(ctx, id); !errors.Is(err, ErrProtocol) {
			t.Fatalf("duplicate VMID = %v", err)
		}

		mu.Lock()
		dupResource = false
		vmidMissing = true
		mu.Unlock()
		if _, err := c.Get(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing VMID = %v", err)
		}

		mu.Lock()
		vmidMissing = false
		resName = "other-name"
		mu.Unlock()
		if _, err := c.Get(ctx, id); !errors.Is(err, ErrSettling) || !errors.Is(err, ErrConflict) {
			t.Fatalf("name settling mismatch = %v", err)
		}

		for _, tc := range []struct {
			name string
			set  func()
			want error
		}{
			{"node conflict", func() { resNode = "pve2" }, ErrConflict},
			{"pool conflict", func() { resPool = "other" }, ErrConflict},
			{"resource template conflict", func() { resTemplate = 1 }, ErrConflict},
			{"config name conflict", func() { cfgName = "other" }, ErrConflict},
			{"bad config digest", func() { cfgDigest = "short" }, ErrProtocol},
			{"config became template", func() { cfgTemplate = 1 }, ErrConflict},
			{"missing net bridge", func() { net0 = "virtio=AA:BB:CC:DD:EE:FF" }, ErrConflict},
			{"status settling", func() { curStatus = "running" }, ErrSettling},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mu.Lock()
				resNode, resPool, resName, resTemplate = testNode, testPool, testVMName, 0
				cfgName, cfgDigest, cfgTemplate = testVMName, testDigest, 0
				net0 = "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr19"
				curStatus = "stopped"
				tc.set()
				mu.Unlock()
				if _, err := c.Get(ctx, id); !errors.Is(err, tc.want) {
					t.Fatalf("Get(%s) = %v, want %v", tc.name, err, tc.want)
				}
			})
		}
	})

	t.Run("mutateAndVerify and waitTask edge outcomes", func(t *testing.T) {
		var (
			mu         sync.Mutex
			postStatus = http.StatusOK
			postUPID   = fmt.Sprintf("UPID:%s:0001:0002:0004:qmstart:%s:root@pam:", testNode, id.InstanceID)
			taskStatus = "stopped"
			taskUPID   = postUPID
			curStatus  = "running"
		)

		mux := http.NewServeMux()
		mux.HandleFunc("/api2/json/cluster/resources", func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			writeJSONEnvelope(w, http.StatusOK, []map[string]any{{
				"vmid": testVMID, "type": "qemu", "node": testNode, "pool": testPool,
				"name": id.Name, "status": "running", "template": 0,
			}})
		})
		mux.HandleFunc("/api2/json/nodes/pve1/qemu/9020/config", func(w http.ResponseWriter, _ *http.Request) {
			writeJSONEnvelope(w, http.StatusOK, map[string]any{
				"name": id.Name, "description": identityMarker(id), "digest": testDigest,
				"protection": 0, "template": 0, "scsi0": "ra8-tf-lab:vm-9020-disk-0", "net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr19",
			})
		})
		mux.HandleFunc("/api2/json/nodes/pve1/qemu/9020/status/current", func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			writeJSONEnvelope(w, http.StatusOK, map[string]any{"vmid": testVMID, "status": curStatus})
		})
		mux.HandleFunc("/api2/json/nodes/pve1/qemu/9020/status/start", func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if postStatus != http.StatusOK {
				w.WriteHeader(postStatus)
				return
			}
			writeJSONEnvelope(w, http.StatusOK, postUPID)
		})
		mux.HandleFunc("/api2/json/nodes/pve1/tasks/"+postUPID+"/status", func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			writeJSONEnvelope(w, http.StatusOK, map[string]any{
				"upid": taskUPID, "node": testNode, "id": "9020", "type": "qmstart",
				"status": taskStatus, "exitstatus": "OK",
			})
		})

		c, _, _ := newTestClientWithHandler(t, mux)

		mu.Lock()
		postStatus = http.StatusBadRequest
		mu.Unlock()
		if _, err := c.mutateAndVerify(ctx, Action{ID: testActionOpID}, http.MethodPost, vmPath(testNode, testVMID)+"/status/start", nil, id, testVMID, "start"); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("HTTP 400 mutate = %v", err)
		}

		var unknown *UnknownOutcomeError
		mu.Lock()
		postStatus = http.StatusInternalServerError
		mu.Unlock()
		if _, err := c.mutateAndVerify(ctx, Action{ID: testActionOpID}, http.MethodPost, vmPath(testNode, testVMID)+"/status/start", nil, id, testVMID, "start"); !errors.As(err, &unknown) {
			t.Fatalf("HTTP 500 mutate = %v, want UnknownOutcomeError", err)
		}

		mu.Lock()
		postStatus = http.StatusOK
		postUPID = "bad-upid"
		mu.Unlock()
		if _, err := c.mutateAndVerify(ctx, Action{ID: testActionOpID}, http.MethodPost, vmPath(testNode, testVMID)+"/status/start", nil, id, testVMID, "start"); !errors.As(err, &unknown) {
			t.Fatalf("bad UPID mutate = %v, want UnknownOutcomeError", err)
		}

		goodUPID := fmt.Sprintf("UPID:%s:0001:0002:0004:qmstart:%s:root@pam:", testNode, id.InstanceID)
		mu.Lock()
		postUPID = goodUPID
		taskUPID = "other"
		mu.Unlock()
		if _, err := c.Reconcile(ctx, testActionOpID, id, "start", goodUPID); !errors.As(err, &unknown) {
			t.Fatalf("task UPID mismatch = %v", err)
		}

		mu.Lock()
		taskUPID = goodUPID
		taskStatus = "paused"
		mu.Unlock()
		if _, err := c.Reconcile(ctx, testActionOpID, id, "start", goodUPID); !errors.As(err, &unknown) {
			t.Fatalf("unexpected task status = %v", err)
		}

		// verifyAfterTask: destroy when VM still exists returns UnknownOutcomeError
		if _, err := c.verifyAfterTask(ctx, testActionOpID, goodUPID, id, testVMID, "destroy"); !errors.As(err, &unknown) {
			t.Fatalf("destroy still present = %v", err)
		}
		// verifyAfterTask: clone when VM is running instead of stopped returns UnknownOutcomeError
		mu.Lock()
		curStatus = "running"
		mu.Unlock()
		if _, err := c.verifyAfterTask(ctx, testActionOpID, goodUPID, id, testVMID, "clone"); !errors.As(err, &unknown) {
			t.Fatalf("clone status mismatch = %v", err)
		}
	})
}
