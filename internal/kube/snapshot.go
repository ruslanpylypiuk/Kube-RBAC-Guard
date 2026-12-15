// Package kube reads the RBAC snapshot, read-only, from the API server or
// from a file written by `kubectl get -o yaml`.
package kube

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// Client builds a clientset from a kubeconfig path (empty: default loading
// rules) and an optional context name.
func Client(kubeconfig, kubeContext string) (kubernetes.Interface, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if kubeconfig != "" {
		rules.ExplicitPath = kubeconfig
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules,
		&clientcmd.ConfigOverrides{CurrentContext: kubeContext}).ClientConfig()
	if err != nil {
		return nil, err
	}
	cfg.UserAgent = "kuberbacguard"
	return kubernetes.NewForConfig(cfg)
}

const pageSize = 500

// LoadSnapshot lists Roles, ClusterRoles, RoleBindings and ClusterRoleBindings in all namespaces.
func LoadSnapshot(ctx context.Context, cs kubernetes.Interface) (rbac.Snapshot, error) {
	var s rbac.Snapshot
	r := cs.RbacV1()
	for opts := (metav1.ListOptions{Limit: pageSize}); ; {
		l, err := r.Roles("").List(ctx, opts)
		if err != nil {
			return s, fmt.Errorf("list roles: %w", err)
		}
		s.Roles = append(s.Roles, l.Items...)
		if opts.Continue = l.Continue; opts.Continue == "" {
			break
		}
	}
	for opts := (metav1.ListOptions{Limit: pageSize}); ; {
		l, err := r.ClusterRoles().List(ctx, opts)
		if err != nil {
			return s, fmt.Errorf("list clusterroles: %w", err)
		}
		s.ClusterRoles = append(s.ClusterRoles, l.Items...)
		if opts.Continue = l.Continue; opts.Continue == "" {
			break
		}
	}
	for opts := (metav1.ListOptions{Limit: pageSize}); ; {
		l, err := r.RoleBindings("").List(ctx, opts)
		if err != nil {
			return s, fmt.Errorf("list rolebindings: %w", err)
		}
		s.RoleBindings = append(s.RoleBindings, l.Items...)
		if opts.Continue = l.Continue; opts.Continue == "" {
			break
		}
	}
	for opts := (metav1.ListOptions{Limit: pageSize}); ; {
		l, err := r.ClusterRoleBindings().List(ctx, opts)
		if err != nil {
			return s, fmt.Errorf("list clusterrolebindings: %w", err)
		}
		s.ClusterRoleBindings = append(s.ClusterRoleBindings, l.Items...)
		if opts.Continue = l.Continue; opts.Continue == "" {
			break
		}
	}
	return s, nil
}

// ReadSnapshotFile reads RBAC objects from YAML or JSON: single objects,
// v1 Lists, or several YAML documents. Other kinds are ignored.
func ReadSnapshotFile(path string) (rbac.Snapshot, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the path is an operator-supplied flag
	if err != nil {
		return rbac.Snapshot{}, err
	}
	return ParseSnapshot(data)
}

func ParseSnapshot(data []byte) (rbac.Snapshot, error) {
	var s rbac.Snapshot
	dec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	for {
		var raw json.RawMessage
		if err := dec.Decode(&raw); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return s, err
		}
		if len(bytes.TrimSpace(raw)) == 0 || string(raw) == "null" {
			continue
		}
		if err := addObject(&s, raw); err != nil {
			return s, err
		}
	}
	return s, nil
}

func addObject(s *rbac.Snapshot, raw json.RawMessage) error {
	var meta struct {
		Kind  string            `json:"kind"`
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return err
	}
	var err error
	switch meta.Kind {
	case "List", "RoleList", "ClusterRoleList", "RoleBindingList", "ClusterRoleBindingList":
		for _, item := range meta.Items {
			if err := addObject(s, item); err != nil {
				return err
			}
		}
	case rbac.KindRole:
		var o rbacv1.Role
		if err = json.Unmarshal(raw, &o); err == nil {
			s.Roles = append(s.Roles, o)
		}
	case rbac.KindClusterRole:
		var o rbacv1.ClusterRole
		if err = json.Unmarshal(raw, &o); err == nil {
			s.ClusterRoles = append(s.ClusterRoles, o)
		}
	case rbac.KindRoleBinding:
		var o rbacv1.RoleBinding
		if err = json.Unmarshal(raw, &o); err == nil {
			s.RoleBindings = append(s.RoleBindings, o)
		}
	case rbac.KindClusterRoleBinding:
		var o rbacv1.ClusterRoleBinding
		if err = json.Unmarshal(raw, &o); err == nil {
			s.ClusterRoleBindings = append(s.ClusterRoleBindings, o)
		}
	}
	return err
}
