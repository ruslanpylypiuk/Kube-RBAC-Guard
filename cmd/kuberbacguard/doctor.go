package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/auditpolicy"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/doctor"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/kube"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/source"
	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/store"
)

// mainProcess has the command line of process 1, which in a container of the
// chart is the collector. Tests replace it.
var mainProcess = "/proc/1/cmdline"

// kubeClient connects to the Kubernetes API; tests replace it.
var kubeClient = kube.Client

func runDoctor(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig (default: standard loading rules, then in-cluster)")
	kubeContext := fs.String("context", "", "kubeconfig context")
	snapshotFile := fs.String("snapshot-file", "", "check RBAC read from this file ("+rbac.SnapshotCommand+") instead of the API")
	mode := fs.String("mode", "", "how the audit log is collected: file, webhook or eks, as in collect (default: file with --audit-log, eks with --eks-cluster)")
	auditLog := fs.String("audit-log", "", "file mode: path of the API server audit log, of which the last 8 MiB are read")
	eksCluster := fs.String("eks-cluster", "", "eks mode: EKS cluster name; also the default --cluster")
	region := fs.String("region", "", "eks mode: AWS region of the cluster (default: AWS_REGION or the profile's region)")
	logGroup := fs.String("log-group", "", "eks mode: log group of the control-plane logs (default /aws/eks/<eks-cluster>/cluster)")
	var hook doctor.Webhook
	fs.StringVar(&hook.Listen, "listen", ":8443", "webhook mode: address the collector receives audit batches on")
	fs.StringVar(&hook.CertFile, "tls-cert-file", "", "webhook mode: TLS certificate (PEM)")
	fs.StringVar(&hook.KeyFile, "tls-key-file", "", "webhook mode: TLS private key (PEM)")
	fs.StringVar(&hook.ClientCAFile, "tls-client-ca-file", "", "webhook mode: CA (PEM) of the client certificates the collector accepts")
	fs.BoolVar(&hook.InsecureHTTP, "insecure-http", false, "webhook mode: the collector serves plain HTTP")
	policyFile := fs.String("audit-policy-file", "", "the audit policy the API server runs with (its --audit-policy-file), to check what it keeps out of the log")
	db := fs.String("db", "kuberbacguard.db", "database of collect: a SQLite file, or a postgres://user@host/db URL without a password")
	dbPasswordFile := fs.String("db-password-file", "", "file holding the password of a postgres:// --db (default: PGPASSWORD)")
	cluster := fs.String("cluster", "default", "cluster name used by collect")
	clusterUID := fs.String("cluster-uid", "", "the cluster's identity, if collect was given one (default: the UID of ClusterRole cluster-admin)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	collector := collectorFlags(fs, set)

	if *mode == "" {
		switch {
		case *auditLog != "":
			*mode = "file"
		case *eksCluster != "":
			*mode = "eks"
		}
	}
	switch {
	case !slices.Contains([]string{"", "file", "webhook", "eks"}, *mode):
		return usageError{"doctor", errors.New("--mode must be file, webhook or eks")}
	case *mode == "file" && *auditLog == "":
		return usageError{"doctor", errors.New("--audit-log is required in file mode")}
	case *mode == "eks" && *eksCluster == "":
		return usageError{"doctor", errors.New("--eks-cluster is required in eks mode")}
	case *mode == "webhook" && !hook.InsecureHTTP && (hook.CertFile == "" || hook.KeyFile == ""):
		return usageError{"doctor", errors.New("webhook mode needs --tls-cert-file and --tls-key-file, or --insecure-http")}
	}
	if *mode == "eks" && !set["cluster"] {
		*cluster = *eksCluster
	}

	var checks []doctor.Check
	add := func(c ...doctor.Check) { checks = append(checks, c...) }
	uid := ""
	if *snapshotFile != "" {
		if s, err := kube.ReadSnapshotFile(*snapshotFile); err != nil {
			add(doctor.Check{Name: "RBAC file", Status: doctor.Fail, Found: err.Error(), Fix: "Write it with " + rbac.SnapshotCommand})
		} else {
			add(doctor.Dated(s, "Write the file with "+rbac.SnapshotCommand))
			uid = kube.Identity(s)
		}
	} else if cs, err := kubeClient(*kubeconfig, *kubeContext); err != nil {
		add(doctor.Check{Name: "API", Status: doctor.Fail, Found: "no Kubernetes API to read RBAC from: " + err.Error(), Fix: "Pass --kubeconfig, or --snapshot-file to read the RBAC from a file."})
	} else {
		var c []doctor.Check
		c, uid = doctor.Cluster(ctx, cs)
		add(c...)
	}

	var sample doctor.Sample
	switch *mode {
	case "file":
		var err error
		if sample, err = doctor.SampleFile(*auditLog); err != nil {
			add(unreadable(err, "Check the path, and that this user may read it: the API server writes the log for root alone. Run doctor and collect as root, or on the control-plane node."))
		} else {
			add(doctor.Log(*auditLog, sample, now())...)
		}
	case "eks":
		cw, err := source.NewEKS(ctx, *region, *eksCluster, *logGroup)
		if err == nil {
			sample, err = doctor.SampleSearch(ctx, cw, now(), eksMinInterval)
		}
		if err != nil {
			add(unreadable(err, "The AWS identity needs logs:FilterLogEvents on the log group, and the cluster must ship its audit log (docs/deploy.md, EKS)."))
		} else {
			add(doctor.Log(cw.LogGroup+" in "+cw.Region, sample, now())...)
		}
	case "webhook":
		add(hook.Check(ctx, now())...)
	default:
		add(doctor.Check{Name: "audit log", Status: doctor.Warn, Found: "not checked", Fix: "Pass the flags of collect that name it: --audit-log, --eks-cluster, or --mode webhook."})
	}

	if *policyFile == "" {
		add(doctor.Check{Name: "audit policy", Status: doctor.Warn, Found: "not checked, so nothing tells what the log leaves out",
			Fix: "Pass --audit-policy-file with a copy of the file that the API server's flag of this name gives."})
	} else if p, err := auditpolicy.ReadFile(*policyFile); err != nil {
		add(doctor.Check{Name: "audit policy", Status: doctor.Fail, Found: err.Error(), Fix: "Give the policy the API server runs with."})
	} else {
		add(doctor.Policy(p, sample)...)
	}

	if *clusterUID != "" {
		uid = *clusterUID
	}
	role := store.Reads
	if *mode != "" {
		role = store.Collects
	}
	add(doctor.Database{Target: *db, PasswordFile: *dbPasswordFile, Cluster: *cluster, ClusterUID: uid, Role: role}.Check(ctx, now())...)
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		add(doctor.Pod(*cluster, *db, doctor.CgroupMemory)...)
	}

	fmt.Fprintf(stdout, "kuberbacguard %s doctor, %s. It changes nothing.\n", buildVersion(), now().UTC().Format(time.RFC3339))
	if len(collector) > 0 {
		fmt.Fprintf(stdout, "From the collector in this container: %s\n", strings.Join(collector, " "))
	}
	fmt.Fprintln(stdout)
	if err := doctor.Write(stdout, checks); err != nil {
		return err
	}
	if n := doctor.Failed(checks); n > 0 {
		return fmt.Errorf("doctor: %d of %d checks failed", n, len(checks))
	}
	return nil
}

func unreadable(err error, fix string) doctor.Check {
	return doctor.Check{Name: "audit log", Status: doctor.Fail, Found: "it cannot be read: " + err.Error(), Fix: fix}
}

// collectorFlags gives the flags of fs that are not in set the values they have
// on the command line of a collector that is process 1, as in the chart's
// containers, and returns those it took. It adds them to set.
func collectorFlags(fs *flag.FlagSet, set map[string]bool) []string {
	line, err := os.ReadFile(mainProcess)
	args := strings.Split(string(bytes.TrimSuffix(line, []byte{0})), "\x00")
	if err != nil || len(args) < 2 || strings.TrimSuffix(filepath.Base(args[0]), ".exe") != "kuberbacguard" || args[1] != "collect" {
		return nil
	}
	var took []string
	for i := 2; i < len(args); i++ {
		name, value, hasValue := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		f := fs.Lookup(name)
		if args[i] == name || f == nil || set[name] {
			continue
		}
		if b, ok := f.Value.(interface{ IsBoolFlag() bool }); !hasValue && ok && b.IsBoolFlag() {
			value = "true"
		} else if !hasValue && i+1 < len(args) {
			i++
			value = args[i]
		}
		if f.Value.Set(value) == nil {
			set[name] = true
			took = append(took, "--"+name+"="+value)
		}
	}
	return took
}
