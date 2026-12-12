package scan

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SiriusScan/app-scanner/internal/scribe"
	"github.com/SiriusScan/go-api/sirius"
)

func TestManagementReadPolicySavedProfile(t *testing.T) {
	ctx := context.Background()
	t.Setenv("SIRIUS_API_KEY", "fixture-key")
	t.Setenv("SIRIUS_API_KEY_FILE", "")
	catalog := scribe.NewCatalog(os.Getenv("MANAGEMENT_READ_POLICY_REPO"), nil)
	if err := catalog.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	runner, err := scribe.NewRunner(catalog, scribe.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	const (
		canaryPod       = "canary-payments-pod-7f8b"
		canaryNS        = "canary-prod-ns"
		canaryNode      = "canary-worker-09.internal"
		canaryDockerID  = "canarydockerdeadbeef1234567890"
		canaryDockerImg = "registry.internal/canary/secrets:1.0"
		canaryEtcdID    = "canaryetcd0001"
		canaryPeerHTTP  = "http://10.88.0.10:2380"
		canaryPeerHTTPS = "https://10.88.0.11:2380"
		canaryScrapeURL = "http://10.88.1.50:9100/metrics"
		canaryLabelVal  = "canary-job-billing"
		canaryConsulSvc = "canary-vault-backend"
		canarySpringSec = "CANARY_SPRING_JWT_SIGNING_SECRET"
		canarySpringRte = "/internal/canary/export-secrets"
		canaryThreadNm  = "canary-worker-thread-99"
		canaryClassNm   = "com.canary.SecretController"
		canaryHadoopHst = "canary-datanode-01.corp.local"
		canaryHBaseHst  = "canary-regionserver-01.corp.local"
	)

	kubeletBody := fmt.Sprintf("# HELP kubelet_running_pods Number of pods\n# TYPE kubelet_running_pods gauge\nkubelet_running_pods{node=%q} 14\n# TYPE kubelet_http_requests_total counter\nkubelet_http_requests_total{method=\"GET\",path=\"/metrics\"} 8\n", canaryNode)
	k8sBody := fmt.Sprintf(`{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"100"},"items":[{"metadata":{"name":%q,"namespace":%q}},{"metadata":{"name":"pod-2","namespace":"default"}}]}`, canaryPod, canaryNS)
	dockerBody := fmt.Sprintf(`[{"Id":%q,"Names":["/web"],"Image":%q,"State":"running"},{"Id":"id2","Names":["/db"],"Image":"postgres:16","State":"running"}]`, canaryDockerID, canaryDockerImg)
	etcdMixedBody := fmt.Sprintf(`{"members":[{"id":%q,"name":"m1","peerURLs":[%q],"clientURLs":["http://10.88.0.10:2379"]},{"id":"m2","name":"m2","peerURLs":[%q],"clientURLs":["https://10.88.0.11:2379"]}]}`, canaryEtcdID, canaryPeerHTTP, canaryPeerHTTPS)
	etcdHTTPSOnlyBody := fmt.Sprintf(`{"members":[{"id":%q,"name":"m1","peerURLs":[%q],"clientURLs":["https://10.88.0.11:2379"]}]}`, canaryEtcdID, canaryPeerHTTPS)
	promBody := fmt.Sprintf(`{"status":"success","data":{"activeTargets":[{"scrapeUrl":%q,"health":"up","labels":{"job":%q}},{"scrapeUrl":"http://10.88.1.51:9100/metrics","health":"down","labels":{"job":"node"}}]}}`, canaryScrapeURL, canaryLabelVal)
	consulBody := fmt.Sprintf(`{"consul":[],"%s":["v1","primary"],"redis":["cache"]}`, canaryConsulSvc)
	rabbitBody := `{"management_version":"3.13.7","rabbitmq_version":"3.13.7","object_totals":{"channels":4,"connections":2,"consumers":3,"exchanges":8,"queues":5},"queue_totals":{"messages":10}}`
	springEnvBody := fmt.Sprintf(`{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment","properties":{"JWT_SECRET":{"value":%q}}},{"name":"applicationConfig","properties":{"server.port":{"value":8080}}}]}`, canarySpringSec)
	springMappingsBody := fmt.Sprintf(`{"contexts":{"application":{"mappings":{"dispatcherServlets":{"dispatcherServlet":[{"predicate":%q,"handler":%q},{"predicate":"/health","handler":"Health"}]},"servlets":[{"name":"dispatcher"}],"servletFilters":[{"name":"authFilter"}]}}}}`, canarySpringRte, canaryClassNm)
	springThreadsBody := fmt.Sprintf(`{"threads":[{"threadName":%q,"threadId":42,"threadState":"RUNNABLE","stackTrace":[{"className":%q,"methodName":"handle","lineNumber":77}]},{"threadName":"main","threadId":1,"threadState":"WAITING","stackTrace":[]}]}`, canaryThreadNm, canaryClassNm)
	hadoopBody := fmt.Sprintf(`{"beans":[{"name":"Hadoop:service=NameNode,name=FSNamesystem","NumLiveDataNodes":3,"NumDeadDataNodes":1,"CapacityTotal":1000000,"FilesTotal":500,"LiveNodes":"{\"%s\":{}}"}]}`, canaryHadoopHst)
	hbaseBody := fmt.Sprintf(`{"beans":[{"name":"Hadoop:service=HBase,name=Master,sub=Server","numRegionServers":4,"numDeadRegionServers":0,"averageLoad":2.5,"IsActiveMaster":true,"tag.liveRegionServers":%q}]}`, canaryHBaseHst)

	type routeResp struct {
		status      int
		contentType string
		headers     map[string]string
		body        string
	}
	type wantFinding struct {
		vid           string
		product       string
		resourceClass string
		itemCount     float64
		extra         map[string]any
	}

	for _, tc := range []struct {
		name         string
		check        string
		pathArg      string
		routes       map[string]routeResp
		wantPaths    []string
		enforceOff   bool
		wrongPort    bool
		forged       bool
		wantFindings []wantFinding
	}{
		{
			name:    "kubelet metrics positive",
			check:   "kubelet_metrics",
			routes:  map[string]routeResp{"/metrics": {200, "text/plain; version=0.0.4", nil, kubeletBody}},
			wantPaths: []string{"/metrics"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-KUBELET-METRICS", product: "kubelet", resourceClass: "kubelet_metrics", itemCount: 2,
			}},
		},
		{
			name:    "k8s workloads positive",
			check:   "k8s_workloads",
			routes:  map[string]routeResp{"/api/v1/pods": {200, "application/json", nil, k8sBody}},
			wantPaths: []string{"/api/v1/pods"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-K8S-WORKLOADS", product: "kubernetes", resourceClass: "pod_list", itemCount: 2,
			}},
		},
		{
			name:   "k8s api discovery negative",
			check:  "k8s_workloads",
			routes: map[string]routeResp{"/api/v1/pods": {200, "application/json", nil, `{"kind":"APIVersions","versions":["v1"]}`}},
			wantPaths: []string{"/api/v1/pods"},
		},
		{
			name:    "docker inventory positive",
			check:   "docker_inventory",
			routes:  map[string]routeResp{"/containers/json": {200, "application/json", map[string]string{"Api-Version": "1.45"}, dockerBody}},
			wantPaths: []string{"/containers/json"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-DOCKER-INVENTORY", product: "docker", resourceClass: "container_inventory", itemCount: 2,
				extra: map[string]any{"api_version": "1.45"},
			}},
		},
		{
			name:   "docker missing api-version negative",
			check:  "docker_inventory",
			routes: map[string]routeResp{"/containers/json": {200, "application/json", nil, dockerBody}},
			wantPaths: []string{"/containers/json"},
		},
		{
			name:    "etcd members positive",
			check:   "etcd_members",
			routes:  map[string]routeResp{"/v2/members": {200, "application/json", nil, etcdMixedBody}},
			wantPaths: []string{"/v2/members"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-ETCD-MEMBERS", product: "etcd", resourceClass: "cluster_members", itemCount: 2,
			}},
		},
		{
			name:    "etcd no peer tls positive",
			check:   "etcd_no_peer_tls",
			routes:  map[string]routeResp{"/v2/members": {200, "application/json", nil, etcdMixedBody}},
			wantPaths: []string{"/v2/members"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-ETCD-NO-PEER-TLS", product: "etcd", resourceClass: "peer_transport_urls", itemCount: 1,
				extra: map[string]any{"http_peer_url_count": float64(1), "https_peer_url_count": float64(1)},
			}},
		},
		{
			name:    "etcd_all mixed emits 2 findings from 1 GET",
			check:   "etcd_all",
			routes:  map[string]routeResp{"/v2/members": {200, "application/json", nil, etcdMixedBody}},
			wantPaths: []string{"/v2/members"},
			wantFindings: []wantFinding{
				{vid: "SCRIBE-MANAGEMENT-READ-POLICY-ETCD-MEMBERS", product: "etcd", resourceClass: "cluster_members", itemCount: 2},
				{vid: "SCRIBE-MANAGEMENT-READ-POLICY-ETCD-NO-PEER-TLS", product: "etcd", resourceClass: "peer_transport_urls", itemCount: 1, extra: map[string]any{"http_peer_url_count": float64(1), "https_peer_url_count": float64(1)}},
			},
		},
		{
			name:    "etcd_all https only emits only ETCD-MEMBERS",
			check:   "etcd_all",
			routes:  map[string]routeResp{"/v2/members": {200, "application/json", nil, etcdHTTPSOnlyBody}},
			wantPaths: []string{"/v2/members"},
			wantFindings: []wantFinding{
				{vid: "SCRIBE-MANAGEMENT-READ-POLICY-ETCD-MEMBERS", product: "etcd", resourceClass: "cluster_members", itemCount: 1},
			},
		},
		{
			name:    "prometheus targets positive",
			check:   "prometheus_targets",
			routes:  map[string]routeResp{"/api/v1/targets": {200, "application/json", nil, promBody}},
			wantPaths: []string{"/api/v1/targets"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-PROMETHEUS-TARGETS", product: "prometheus", resourceClass: "scrape_targets", itemCount: 2,
			}},
		},
		{
			name:    "consul catalog positive",
			check:   "consul_catalog",
			routes:  map[string]routeResp{"/v1/catalog/services": {200, "application/json", map[string]string{"X-Consul-Index": "17"}, consulBody}},
			wantPaths: []string{"/v1/catalog/services"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-CONSUL-CATALOG", product: "consul", resourceClass: "service_catalog", itemCount: 3,
			}},
		},
		{
			name:   "consul missing x-consul-index negative",
			check:  "consul_catalog",
			routes: map[string]routeResp{"/v1/catalog/services": {200, "application/json", nil, consulBody}},
			wantPaths: []string{"/v1/catalog/services"},
		},
		{
			name:    "rabbitmq overview positive",
			check:   "rabbitmq_overview",
			routes:  map[string]routeResp{"/api/overview": {200, "application/json", nil, rabbitBody}},
			wantPaths: []string{"/api/overview"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-RABBITMQ-OVERVIEW", product: "rabbitmq", resourceClass: "management_overview", itemCount: 5,
			}},
		},
		{
			name:   "rabbitmq html login negative",
			check:  "rabbitmq_overview",
			routes: map[string]routeResp{"/api/overview": {200, "text/html", nil, "<html><body><title>RabbitMQ Management</title><form><input type=\"password\"></form></body></html>"}},
			wantPaths: []string{"/api/overview"},
		},
		{
			name:    "spring env positive",
			check:   "spring_env",
			routes:  map[string]routeResp{"/actuator/env": {200, "application/vnd.spring-boot.actuator.v3+json", nil, springEnvBody}},
			wantPaths: []string{"/actuator/env"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-SPRING-ENV", product: "spring_boot", resourceClass: "actuator_env", itemCount: 2,
			}},
		},
		{
			name:    "spring mappings positive",
			check:   "spring_mappings",
			routes:  map[string]routeResp{"/actuator/mappings": {200, "application/vnd.spring-boot.actuator.v3+json", nil, springMappingsBody}},
			wantPaths: []string{"/actuator/mappings"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-SPRING-MAPPINGS", product: "spring_boot", resourceClass: "actuator_mappings", itemCount: 4,
			}},
		},
		{
			name:    "spring threads positive",
			check:   "spring_threads",
			routes:  map[string]routeResp{"/actuator/threaddump": {200, "application/vnd.spring-boot.actuator.v3+json", nil, springThreadsBody}},
			wantPaths: []string{"/actuator/threaddump"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-SPRING-THREADS", product: "spring_boot", resourceClass: "actuator_threaddump", itemCount: 2,
			}},
		},
		{
			name:  "spring_all emits all 3 findings in 1 run",
			check: "spring_all",
			routes: map[string]routeResp{
				"/actuator/env":        {200, "application/vnd.spring-boot.actuator.v3+json", nil, springEnvBody},
				"/actuator/mappings":   {200, "application/vnd.spring-boot.actuator.v3+json", nil, springMappingsBody},
				"/actuator/threaddump": {200, "application/vnd.spring-boot.actuator.v3+json", nil, springThreadsBody},
			},
			wantPaths: []string{"/actuator/env", "/actuator/mappings", "/actuator/threaddump"},
			wantFindings: []wantFinding{
				{vid: "SCRIBE-MANAGEMENT-READ-POLICY-SPRING-ENV", product: "spring_boot", resourceClass: "actuator_env", itemCount: 2},
				{vid: "SCRIBE-MANAGEMENT-READ-POLICY-SPRING-MAPPINGS", product: "spring_boot", resourceClass: "actuator_mappings", itemCount: 4},
				{vid: "SCRIBE-MANAGEMENT-READ-POLICY-SPRING-THREADS", product: "spring_boot", resourceClass: "actuator_threaddump", itemCount: 2},
			},
		},
		{
			name:   "spring non-actuator json negative",
			check:  "spring_env",
			routes: map[string]routeResp{"/actuator/env": {200, "application/json", nil, `{"status":"UP","components":{}}`}},
			wantPaths: []string{"/actuator/env"},
		},
		{
			name:    "hadoop nodes positive",
			check:   "hadoop_nodes",
			routes:  map[string]routeResp{"/jmx?qry=Hadoop:service=NameNode,name=FSNamesystem": {200, "application/json", nil, hadoopBody}},
			wantPaths: []string{"/jmx?qry=Hadoop:service=NameNode,name=FSNamesystem"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-HADOOP-NODES", product: "hadoop_namenode", resourceClass: "namenode_health", itemCount: 4,
			}},
		},
		{
			name:    "hbase master positive",
			check:   "hbase_master",
			routes:  map[string]routeResp{"/jmx?qry=Hadoop:service=HBase,name=Master,sub=Server": {200, "application/json", nil, hbaseBody}},
			wantPaths: []string{"/jmx?qry=Hadoop:service=HBase,name=Master,sub=Server"},
			wantFindings: []wantFinding{{
				vid: "SCRIBE-MANAGEMENT-READ-POLICY-HBASE-MASTER", product: "hbase_master", resourceClass: "master_status", itemCount: 4,
			}},
		},
		{
			name:   "negative 401 unauthorized",
			check:  "k8s_workloads",
			routes: map[string]routeResp{"/api/v1/pods": {401, "application/json", nil, `{"kind":"Status","status":"Failure","code":401}`}},
			wantPaths: []string{"/api/v1/pods"},
		},
		{
			name:   "inconclusive truncated >768KiB body",
			check:  "consul_catalog",
			routes: map[string]routeResp{"/v1/catalog/services": {200, "application/json", map[string]string{"X-Consul-Index": "1"}, `{"consul":[]` + strings.Repeat(`,"svc":["a"]`, 67000) + `}`}},
			wantPaths: []string{"/v1/catalog/services"},
		},
		{
			name:       "enforce policy false",
			check:      "etcd_members",
			enforceOff: true,
		},
		{
			name:    "path rejected with spring_all",
			check:   "spring_all",
			pathArg: "/actuator/env",
		},
		{
			name:      "wrong endpoint",
			check:     "docker_inventory",
			wrongPort: true,
		},
		{
			name:   "forged profile evidence",
			check:  "etcd_members",
			forged: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			var requested []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				requested = append(requested, r.URL.RequestURI())
				rr, ok := tc.routes[r.URL.RequestURI()]
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				for k, v := range rr.headers {
					w.Header().Set(k, v)
				}
				if rr.contentType != "" {
					w.Header().Set("Content-Type", rr.contentType)
				}
				w.WriteHeader(rr.status)
				_, _ = w.Write([]byte(rr.body))
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			port, _ := strconv.Atoi(u.Port())

			var decoyHits atomic.Int32
			decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				decoyHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer decoy.Close()
			du, _ := url.Parse(decoy.URL)
			decoyPort, _ := strconv.Atoi(du.Port())

			kv := &fakeKVStore{data: map[string]string{"scan:mgmt-read": encodeTestScan(t, activeTestScan("mgmt-read", 1))}}
			submitted := make(chan SourcedHostRequest, 8)
			api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request SourcedHostRequest
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				submitted <- request
				w.WriteHeader(http.StatusOK)
			}))
			defer api.Close()

			manager := &ScanManager{
				ctx: ctx, currentScanID: "mgmt-read", apiBaseURL: api.URL, apiHTTPClient: api.Client(),
				scanUpdater: &ScanUpdater{kvStore: kv, keyed: true}, kvStore: kv, logger: &memoryScanLogger{},
				scribe: &scribeRuntime{catalog: catalog, runner: runner},
			}

			selectedPort := port
			if tc.wrongPort {
				selectedPort = 1
			}
			extra := ""
			if tc.pathArg != "" {
				extra += fmt.Sprintf(`,"path":%q`, tc.pathArg)
			}
			if tc.forged {
				extra += `,"item_count":9,"schema_match":true`
			}

			var profile Template
			raw := fmt.Appendf(nil, `{
				"id":"mgmt-read","name":"Management read policy","type":"custom",
				"enabled_scripts":["scribe:management-read-policy"],
				"scan_options":{"scan_types":["vulnerability"]},
				"scribe_policy_args":{"management-read-policy":{
					"endpoint_ip":"127.0.0.1","endpoint_port":%d,
					"policy_id":"mgmt-auth-policy","vantage_class":"internal",
					"boundary_policy":"cluster-internal-only","check":%q,"enforce_policy":%t%s}}
			}`, selectedPort, tc.check, !tc.enforceOff, extra)
			if err := json.Unmarshal(raw, &profile); err != nil {
				t.Fatal(err)
			}
			templates := NewTemplateManager(kv)
			if err := templates.CreateTemplate(ctx, &profile); err != nil {
				t.Fatal(err)
			}
			plan, err := resolveScanPlanWithModules(ctx, ScanOptions{TemplateID: profile.ID}, templates.GetTemplate, manager.scribeResolver(), nil)
			if tc.forged {
				if err == nil || !strings.Contains(err.Error(), "undeclared policy argument") {
					t.Fatalf("forged evidence escaped admission: %v", err)
				}
				if hits.Load() != 0 {
					t.Fatalf("unexpected hit on forged profile")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			manager.scribeSelection = plan.scribeSelection
			manager.scribePolicyArgs = plan.scribePolicyArgs

			host := sirius.Host{IP: "127.0.0.1", Ports: []sirius.Port{
				{Number: port, Protocol: "tcp", State: "open", ServiceName: "http"},
				{Number: decoyPort, Protocol: "tcp", State: "open", ServiceName: "http"},
			}}
			reports := inventoryReportTally{}
			manager.forHostPorts("").runScribePhase(ctx, host.IP, host, nil, nil, &reports)

			if decoyHits.Load() != 0 {
				t.Fatalf("decoy server hit %d times", decoyHits.Load())
			}
			if len(tc.wantPaths) == 0 {
				if hits.Load() != 0 {
					t.Fatalf("expected 0 hits, got %d (%v)", hits.Load(), requested)
				}
			} else if !reflect.DeepEqual(requested, tc.wantPaths) {
				t.Fatalf("requested paths = %v, want %v", requested, tc.wantPaths)
			}

			if len(tc.wantFindings) == 0 {
				if len(submitted) != 0 {
					t.Fatalf("unexpected submission: %+v", <-submitted)
				}
				return
			}
			if len(submitted) != 1 {
				t.Fatalf("got %d submissions, want one", len(submitted))
			}
			req := <-submitted
			encoded, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			for _, canary := range []string{
				canaryPod, canaryNS, canaryNode, canaryDockerID, canaryDockerImg,
				canaryEtcdID, canaryPeerHTTP, canaryPeerHTTPS, canaryScrapeURL,
				canaryLabelVal, canaryConsulSvc, canarySpringSec, canarySpringRte,
				canaryThreadNm, canaryClassNm, canaryHadoopHst, canaryHBaseHst,
			} {
				if strings.Contains(string(encoded), canary) {
					t.Fatalf("serialized submission leaked canary %q: %s", canary, encoded)
				}
			}
			if len(req.Host.Vulnerabilities) != len(tc.wantFindings) {
				t.Fatalf("got %d findings, want %d: %+v", len(req.Host.Vulnerabilities), len(tc.wantFindings), req.Host.Vulnerabilities)
			}
			for i, wf := range tc.wantFindings {
				record := req.Host.Vulnerabilities[i]
				if record.VID != wf.vid || record.Metadata["port"] != float64(port) || record.Metadata["protocol"] != "tcp" {
					t.Fatalf("finding[%d] mismatch: %+v", i, record)
				}
				wantMeta := map[string]any{
					"product":         wf.product,
					"resource_class":  wf.resourceClass,
					"schema_match":    true,
					"authenticated":   false,
					"item_count":      wf.itemCount,
					"boundary_policy": "cluster-internal-only",
					"policy_id":       "mgmt-auth-policy",
					"vantage_class":   "internal",
					"policy_match":    true,
				}
				for k, v := range wf.extra {
					wantMeta[k] = v
				}
				if got := record.Metadata["finding_metadata"]; !reflect.DeepEqual(got, wantMeta) {
					t.Errorf("finding[%d] metadata = %#v, want %#v", i, got, wantMeta)
				}
			}
		})
	}
}
