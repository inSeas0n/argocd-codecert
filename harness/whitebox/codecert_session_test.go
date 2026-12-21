//go:build argocd_codecert_whitebox

package session

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/argoproj/argo-cd/v3/util/password"
	"github.com/argoproj/argo-cd/v3/util/settings"
)

type ccSessVecs struct {
	Vectors []json.RawMessage `json:"vectors"`
}

func loadSessVecs(t *testing.T) []map[string]any {
	t.Helper()
	p := os.Getenv("ARGOCD_CODECERT_VECTORS_PATH")
	if p == "" {
		t.Fatalf("ARGOCD_CODECERT_VECTORS_PATH not set")
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf ccSessVecs
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var out []map[string]any
	for _, rm := range vf.Vectors {
		var m map[string]any
		if err := json.Unmarshal(rm, &m); err != nil {
			t.Fatalf("unmarshal row: %v", err)
		}
		if s, _ := m["advisory"].(string); s == "A12" {
			out = append(out, m)
		}
	}
	return out
}

func b2iSess(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// raceProbeStorage implements UserStateStorage in memory and tracks concurrent readers
// in GetLoginAttempts so an unlocked VerifyUsernamePassword reliably triggers a TOCTOU race.
type raceProbeStorage struct {
	mu              sync.Mutex
	rw              sync.RWMutex
	attempts        map[string]LoginAttempts
	setCalls        atomic.Int64
	activeCheckers  atomic.Int64
	maxSimultaneous atomic.Int64
	holdDelay       time.Duration
}

func (s *raceProbeStorage) Init(_ context.Context) {}

func (s *raceProbeStorage) GetLoginAttempts() map[string]LoginAttempts {
	cur := s.activeCheckers.Add(1)
	for {
		prev := s.maxSimultaneous.Load()
		if cur <= prev || s.maxSimultaneous.CompareAndSwap(prev, cur) {
			break
		}
	}
	if s.holdDelay > 0 {
		time.Sleep(s.holdDelay)
	}
	s.mu.Lock()
	cp := make(map[string]LoginAttempts, len(s.attempts))
	for k, v := range s.attempts {
		cp[k] = v
	}
	s.mu.Unlock()
	s.activeCheckers.Add(-1)
	return cp
}

func (s *raceProbeStorage) SetLoginAttempts(attempts map[string]LoginAttempts) error {
	s.setCalls.Add(1)
	s.mu.Lock()
	cp := make(map[string]LoginAttempts, len(attempts))
	for k, v := range attempts {
		cp[k] = v
	}
	s.attempts = cp
	s.mu.Unlock()
	return nil
}

func (s *raceProbeStorage) RevokeToken(_ context.Context, _ string, _ time.Duration) error {
	return nil
}
func (s *raceProbeStorage) IsTokenRevoked(_ string) bool { return false }
func (s *raceProbeStorage) GetLockObject() *sync.RWMutex { return &s.rw }

func TestCodeCert_A12_LoginStripeRateLimit(t *testing.T) {
	// Top-level held-mutex panic guard per go_harness_patterns.md (worker goroutines also recover below).
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("WITNESS_A12_LOGIN_STRIPE_RACE_BYPASS: unexpected panic under held stripe lock: %v", r)
		}
	}()

	vecs := loadSessVecs(t)
	if len(vecs) == 0 {
		t.Fatalf("WITNESS_A12_LOGIN_STRIPE_RACE_BYPASS: no A12 vectors loaded")
	}

	hashStr, err := password.HashPassword("correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}
	kubeClient := fake.NewClientset(
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "argocd-cm",
				Namespace: "argocd",
				Labels:    map[string]string{"app.kubernetes.io/part-of": "argocd"},
			},
			Data: map[string]string{
				"admin":         "login",
				"admin.enabled": "true",
			},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "argocd-secret", Namespace: "argocd"},
			Data: map[string][]byte{
				"admin.password":   []byte(hashStr),
				"server.secretkey": []byte("test-secret-key"),
			},
		},
	)
	settingsMgr := settings.NewSettingsManager(t.Context(), kubeClient, "argocd")

	var xs, ys []string
	mismatches := 0
	for i, v := range vecs {
		subkind, _ := v["subkind"].(string)
		if subkind == "fnv32a_stripe" {
			uname, _ := v["username"].(string)
			expHashF, _ := v["expected_fnv32a"].(float64)
			expStripeF, _ := v["expected_stripe"].(float64)
			expHash := uint32(expHashF)
			expStripe := int(expStripeF)

			st := &raceProbeStorage{attempts: map[string]LoginAttempts{}}
			mgr := NewSessionManager(settingsMgr, nil, "", nil, st)
			gotHash := fnv32a(uname)
			gotStripe := mgr.stripeIndex(uname)

			// Binary parity variance: high half vs low half of 256 stripes
			xs = append(xs, b2iSess(expStripe >= 128))
			ys = append(ys, b2iSess(gotStripe >= 128 && gotHash == expHash && gotStripe == expStripe))
			if gotHash != expHash || gotStripe != expStripe || gotStripe < 0 || gotStripe >= loginLockStripes {
				mismatches++
				t.Errorf("WITNESS_A12_LOGIN_STRIPE_RACE_BYPASS: vec[%d] user=%q hash=%d(want %d) stripe=%d(want %d)",
					i, uname, gotHash, expHash, gotStripe, expStripe)
			}
			continue
		}

		// rate_limit_burst: live concurrent (*SessionManager).VerifyUsernamePassword burst
		priorF, _ := v["prior_fails"].(float64)
		concF, _ := v["concurrent_reqs"].(float64)
		maxF, _ := v["max_fails"].(float64)
		expAllowedF, _ := v["expected_allowed_attempts"].(float64)
		prior := int(priorF)
		conc := int(concF)
		maxFails := int(maxF)
		expAllowed := int(expAllowedF)

		uname := fmt.Sprintf("user-%d", i)
		st := &raceProbeStorage{
			attempts:  map[string]LoginAttempts{},
			holdDelay: 3 * time.Millisecond,
		}
		if prior > 0 {
			st.attempts[uname] = LoginAttempts{FailCount: prior, LastFailed: time.Now()}
		}
		mgr := NewSessionManager(settingsMgr, nil, "", nil, st)
		mgr.verificationDelayNoiseEnabled = false
		mgr.sleep = func(_ time.Duration) {}

		startCh := make(chan struct{})
		var panicCount atomic.Int64
		var panicMsg atomic.Value
		var wg sync.WaitGroup
		wg.Add(conc)
		for g := 0; g < conc; g++ {
			go func() {
				defer wg.Done()
				defer func() {
					if r := recover(); r != nil {
						panicCount.Add(1)
						panicMsg.CompareAndSwap(nil, fmt.Sprint(r))
					}
				}()
				<-startCh
				_ = mgr.VerifyUsernamePassword(uname, "wrong-password")
			}()
		}
		close(startCh)
		wg.Wait()
		if n := panicCount.Load(); n > 0 {
			t.Fatalf("WITNESS_A12_LOGIN_STRIPE_RACE_BYPASS: %d worker goroutine(s) panicked under held stripe lock: %v",
				n, panicMsg.Load())
		}

		gotAllowed := int(st.setCalls.Load())
		// Under v3.6.7 striped mutex, concurrent requests for uname serialize strictly:
		// maxSimultaneous == 1 and gotAllowed == expAllowed (never exceeding maxFails - prior).
		// Under reverted A12 (unlocked), concurrent requests race past getFailureCount simultaneously -> gotAllowed > expAllowed!
		xs = append(xs, b2iSess(expAllowed > 0))
		ys = append(ys, b2iSess(gotAllowed > 0 && gotAllowed == expAllowed && st.maxSimultaneous.Load() <= 1))
		if gotAllowed != expAllowed || (conc > 1 && prior < maxFails && st.maxSimultaneous.Load() > 1) {
			mismatches++
			t.Errorf("WITNESS_A12_LOGIN_STRIPE_RACE_BYPASS: vec[%d] prior=%d conc=%d max=%d gotAllowed=%d wantAllowed=%d maxSim=%d",
				i, prior, conc, maxFails, gotAllowed, expAllowed, st.maxSimultaneous.Load())
		}
	}
	fmt.Printf("CODECERT_PARITY_A12 checked=%d mismatches=%d xs=%s ys=%s\n",
		len(vecs), mismatches, strings.Join(xs, ","), strings.Join(ys, ","))
}
