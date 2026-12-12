# Management interface read-access policy

Enable `scribe:management-read-policy` in a Community saved profile and set
`scribe_policy_args` (`endpoint_ip`, `endpoint_port`, `policy_id`,
`vantage_class`, `boundary_policy`, `check`, `enforce_policy: true`, and
optional `path` except on `spring_all`) to evaluate any of the 13 management-read
catalog conditions:

| `check` | Default endpoint | Emitted VID(s) |
| --- | --- | --- |
| `kubelet_metrics` | `/metrics` | `SCRIBE-MANAGEMENT-READ-POLICY-KUBELET-METRICS` |
| `k8s_workloads` | `/api/v1/pods` | `SCRIBE-MANAGEMENT-READ-POLICY-K8S-WORKLOADS` |
| `docker_inventory` | `/containers/json` | `SCRIBE-MANAGEMENT-READ-POLICY-DOCKER-INVENTORY` |
| `etcd_members` | `/v2/members` | `SCRIBE-MANAGEMENT-READ-POLICY-ETCD-MEMBERS` |
| `etcd_no_peer_tls` | `/v2/members` | `SCRIBE-MANAGEMENT-READ-POLICY-ETCD-NO-PEER-TLS` |
| `etcd_all` | `/v2/members` | Both `ETCD-MEMBERS` and (if `http://` peer URLs exist) `ETCD-NO-PEER-TLS` from 1 GET |
| `prometheus_targets` | `/api/v1/targets` | `SCRIBE-MANAGEMENT-READ-POLICY-PROMETHEUS-TARGETS` |
| `consul_catalog` | `/v1/catalog/services` | `SCRIBE-MANAGEMENT-READ-POLICY-CONSUL-CATALOG` |
| `rabbitmq_overview` | `/api/overview` | `SCRIBE-MANAGEMENT-READ-POLICY-RABBITMQ-OVERVIEW` |
| `spring_env` | `/actuator/env` | `SCRIBE-MANAGEMENT-READ-POLICY-SPRING-ENV` |
| `spring_mappings` | `/actuator/mappings` | `SCRIBE-MANAGEMENT-READ-POLICY-SPRING-MAPPINGS` |
| `spring_threads` | `/actuator/threaddump` | `SCRIBE-MANAGEMENT-READ-POLICY-SPRING-THREADS` |
| `spring_all` | `/actuator/{env,mappings,threaddump}` | All matching `SPRING-*` findings in 1 run |
| `hadoop_nodes` | `/jmx?qry=Hadoop:service=NameNode,name=FSNamesystem` | `SCRIBE-MANAGEMENT-READ-POLICY-HADOOP-NODES` |
| `hbase_master` | `/jmx?qry=Hadoop:service=HBase,name=Master,sub=Server` | `SCRIBE-MANAGEMENT-READ-POLICY-HBASE-MASTER` |

All checks validate strict schema/header attribution and omit pod names,
namespaces, container IDs/images, peer URLs, scrape URLs/labels, Consul names,
Spring secrets/routes/stack traces, and Hadoop/HBase hostnames.

Run the saved-profile fixture against a Community `app-scanner` checkout:

```sh
python3 scribe/tests/management-read-policy/verify_profile.py /path/to/app-scanner
```
