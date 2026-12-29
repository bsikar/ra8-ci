// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Brighton Sikarskie

package proxmox

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bsikar/ra8-ci/engine/labsupply"
)

func envValue(env []string, key string) (string, bool) {
	prefix := key + "="
	for _, item := range env {
		if strings.HasPrefix(item, prefix) {
			return strings.TrimPrefix(item, prefix), true
		}
	}
	return "", false
}

func TestProxmoxWindowsSSHProxyUsesProfileIPNotHardcoded31(t *testing.T) {
	// Explicit profile IPv4Address overrides default .31.
	args, env, err := buildProxmoxGuestSSHProxyCommand(
		"/repo/scripts/dev/ssh_loopback_proxy.py",
		"172.31.19.0/24",
		"172.31.19.1",
		41001,
		9025,
		labsupply.RunnerProfile{GuestOS: "windows", IPv4Address: "172.31.19.35/24", UserName: "Administrator"},
	)
	if err != nil {
		t.Fatalf("buildProxmoxGuestSSHProxyCommand(explicit IP): %v", err)
	}
	if got, ok := envValue(env, "RA8_LAB_CI_WINDOWS_HOST"); !ok || got != "172.31.19.35" {
		t.Fatalf("RA8_LAB_CI_WINDOWS_HOST = (%q, %v), want 172.31.19.35", got, ok)
	}
	if !strings.Contains(strings.Join(args, " "), "--target guest_windows") {
		t.Fatalf("unexpected args: %v", args)
	}

	// Empty profile IPv4Address with subnet derives per-VMID IP rather than hardcoding .31.
	_, envDerived, err := buildProxmoxGuestSSHProxyCommand(
		"/repo/scripts/dev/ssh_loopback_proxy.py",
		"172.31.19.0/24",
		"172.31.19.1",
		41002,
		9025,
		labsupply.RunnerProfile{GuestOS: "windows", UserName: "Administrator"},
	)
	if err != nil {
		t.Fatalf("buildProxmoxGuestSSHProxyCommand(derived IP): %v", err)
	}
	if got, ok := envValue(envDerived, "RA8_LAB_CI_WINDOWS_HOST"); !ok || got != "172.31.19.35" {
		t.Fatalf("derived RA8_LAB_CI_WINDOWS_HOST = (%q, %v), want 172.31.19.35", got, ok)
	}

	// Reject public or out-of-subnet Windows IPs.
	for _, badIP := range []string{"8.8.8.8/24", "172.20.4.35/24", "not-an-ip"} {
		if _, _, err := buildProxmoxGuestSSHProxyCommand(
			"/repo/scripts/dev/ssh_loopback_proxy.py",
			"172.31.19.0/24",
			"172.31.19.1",
			41003,
			9025,
			labsupply.RunnerProfile{GuestOS: "windows", IPv4Address: badIP},
		); !errors.Is(err, ErrInvalid) {
			t.Fatalf("bad Windows IP %q: err = %v, want ErrInvalid", badIP, err)
		}
	}
}

func TestDestroyAbsentVMReturnsAlreadySatisfied(t *testing.T) {
	ctx := context.Background()
	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/cluster/resources", func(w http.ResponseWriter, _ *http.Request) {
		writeJSONEnvelope(w, http.StatusOK, []map[string]any{
			{"vmid": testTemplateVMID, "type": "qemu", "node": testNode, "name": testTemplateName, "pool": testPool, "status": "stopped", "template": 1},
		})
	})
	c := newConcurrencyTestClient(t, mux, 2, 8, 16384, []int{9020})

	id := Identity{
		InstanceID:          "9020",
		Location:            testNode,
		Scope:               testPool,
		Storage:             testStorage,
		Name:                "ra8-lab-ci-9020",
		ReservationID:       testResID,
		CreationOperationID: testCreateOpID,
	}
	proof := DestroyProof{
		IdleProof: IdleProof{
			InstanceID:    id.InstanceID,
			ReservationID: id.ReservationID,
			EvidenceID:    testEvidenceID,
			ObservedAt:    time.Now(),
			Drained:       true,
			NoActiveJob:   true,
		},
		ApprovalID:           testApprovalID,
		ExpectedConfigDigest: testDigest,
		RunnerDeregistered:   true,
		StateReconciled:      true,
	}

	res, err := c.Destroy(ctx, Action{ID: testActionOpID}, id, proof)
	if err != nil {
		t.Fatalf("Destroy absent VM returned error %v, want AlreadySatisfied", err)
	}
	if !res.AlreadySatisfied {
		t.Fatalf("Destroy absent VM AlreadySatisfied = false, want true (res=%+v)", res)
	}
}

func TestCloneConcurrentCapacityTOCTOUEnforcesCaps(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	vms := make(map[int]map[string]any)
	cloneCalls := 0

	// Synchronize both Clones so both read the empty /cluster/resources list before
	// either reaches acquireCloneCapacity. Then hold Clone 2's template /config check
	// until Clone 1 has completely finished cloning and committed into activeLocalVMs.
	var resWG sync.WaitGroup
	resWG.Add(2)
	resCalls := 0
	cfgCalls := 0
	firstCloneDone := make(chan struct{})

	mux := http.NewServeMux()
	mux.HandleFunc("/api2/json/cluster/resources", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		resCalls++
		idx := resCalls
		out := []map[string]any{
			{"vmid": testTemplateVMID, "type": "qemu", "node": testNode, "name": testTemplateName, "pool": testPool, "status": "stopped", "template": 1, "maxcpu": 4, "maxmem": int64(8192) * 1024 * 1024},
		}
		for _, vm := range vms {
			out = append(out, vm)
		}
		mu.Unlock()
		if idx <= 2 {
			resWG.Done()
			resWG.Wait()
		}
		writeJSONEnvelope(w, http.StatusOK, out)
	})
	mux.HandleFunc(fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/config", testNode, testTemplateVMID), func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		cfgCalls++
		idx := cfgCalls
		mu.Unlock()
		if idx == 2 {
			<-firstCloneDone
		}
		writeJSONEnvelope(w, http.StatusOK, map[string]any{
			"name":     testTemplateName,
			"digest":   testDigest,
			"template": 1,
			"net0":     "virtio=AA:BB:CC:DD:EE:FF,bridge=" + testBridge,
			"scsi0":    testStorage + ":base-9001-disk-0",
		})
	})
	mux.HandleFunc(fmt.Sprintf("/api2/json/nodes/%s/qemu/%d/clone", testNode, testTemplateVMID), func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		newID, _ := strconv.Atoi(r.FormValue("newid"))
		mu.Lock()
		cloneCalls++
		vms[newID] = map[string]any{
			"vmid":     newID,
			"type":     "qemu",
			"node":     testNode,
			"name":     r.FormValue("name"),
			"pool":     testPool,
			"status":   "stopped",
			"template": 0,
			"maxcpu":   4,
			"maxmem":   int64(8192) * 1024 * 1024,
			"desc":     r.FormValue("description"),
		}
		mu.Unlock()
		upid := fmt.Sprintf("UPID:%s:0001:0002:0003:qmclone:%d:root@pam:", testNode, newID)
		writeJSONEnvelope(w, http.StatusOK, upid)
	})
	mux.HandleFunc(fmt.Sprintf("/api2/json/nodes/%s/tasks/", testNode), func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, fmt.Sprintf("/api2/json/nodes/%s/tasks/", testNode)), "/")
		upid := parts[0]
		fields := strings.Split(upid, ":")
		writeJSONEnvelope(w, http.StatusOK, map[string]any{
			"upid":       upid,
			"node":       testNode,
			"id":         fields[6],
			"type":       "qmclone",
			"status":     "stopped",
			"exitstatus": "OK",
		})
	})
	mux.HandleFunc(fmt.Sprintf("/api2/json/nodes/%s/qemu/", testNode), func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, fmt.Sprintf("/api2/json/nodes/%s/qemu/", testNode))
		parts := strings.Split(rest, "/")
		vmid, _ := strconv.Atoi(parts[0])
		mu.Lock()
		vm, ok := vms[vmid]
		mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if len(parts) == 2 && parts[1] == "config" {
			writeJSONEnvelope(w, http.StatusOK, map[string]any{
				"name":        vm["name"],
				"description": vm["desc"],
				"digest":      testDigest,
				"protection":  0,
				"template":    0,
				"net0":        "virtio=AA:BB:CC:DD:EE:FF,bridge=" + testBridge,
				"scsi0":       testStorage + ":vm-" + strconv.Itoa(vmid) + "-disk-0",
			})
			return
		}
		if len(parts) == 3 && parts[1] == "status" && parts[2] == "current" {
			writeJSONEnvelope(w, http.StatusOK, map[string]any{
				"vmid":   vmid,
				"status": "stopped",
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	c := newConcurrencyTestClient(t, mux, 1, 8, 16384, []int{9020, 9022})

	makeSpec := func(vmid, resID, opID string) CloneSpec {
		return CloneSpec{
			TemplateID:     strconv.Itoa(testTemplateVMID),
			TemplateName:   testTemplateName,
			TemplateDigest: testDigest,
			Target: Identity{
				InstanceID:          vmid,
				Location:            testNode,
				Scope:               testPool,
				Storage:             testStorage,
				Name:                "ra8-lab-ci-" + vmid,
				ReservationID:       resID,
				CreationOperationID: opID,
			},
		}
	}

	spec1 := makeSpec("9020", "11111111-1111-4111-8111-111111111111", "11111111-1111-4111-8111-111111111112")
	spec2 := makeSpec("9022", "22222222-2222-4222-8222-222222222221", "22222222-2222-4222-8222-222222222222")

	errs := make([]error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	var closeOnce sync.Once
	go func() {
		defer wg.Done()
		_, errs[0] = c.Clone(ctx, Action{ID: spec1.Target.CreationOperationID}, spec1)
		closeOnce.Do(func() { close(firstCloneDone) })
	}()
	go func() {
		defer wg.Done()
		_, errs[1] = c.Clone(ctx, Action{ID: spec2.Target.CreationOperationID}, spec2)
		closeOnce.Do(func() { close(firstCloneDone) })
	}()
	wg.Wait()

	successes := 0
	unavail := 0
	for _, e := range errs {
		if e == nil {
			successes++
		} else if errors.Is(e, ErrUnavailable) {
			unavail++
		} else {
			t.Fatalf("unexpected clone error: %v", e)
		}
	}
	if successes != 1 || unavail != 1 {
		t.Fatalf("expected 1 success and 1 ErrUnavailable under max_concurrent_vms=1, got successes=%d unavail=%d errs=%v", successes, unavail, errs)
	}
	mu.Lock()
	gotClones := cloneCalls
	mu.Unlock()
	if gotClones != 1 {
		t.Fatalf("expected exactly 1 Proxmox /clone POST, got %d", gotClones)
	}

	// AvailableSlots must report 0 (and not double-count live committed VM).
	avail, err := c.AvailableSlots(ctx)
	if err != nil || avail != 0 {
		t.Fatalf("AvailableSlots = (%d, %v), want (0, nil)", avail, err)
	}
}
