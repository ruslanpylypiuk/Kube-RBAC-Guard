package kube

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"

	"github.com/ruslanpylypiuk/Kube-RBAC-Guard/internal/rbac"
)

// ReadManifests reads the RBAC objects someone is about to apply, from files,
// from every .yaml, .yml and .json file under directories, and from stdin for
// "-". Other kinds are ignored. A Role or RoleBinding that names no namespace
// is put in namespace, as by kubectl apply -n, and refused if that is empty.
// Two different objects of one name are refused as well: nothing tells which
// of them would be applied last.
func ReadManifests(paths []string, stdin io.Reader, namespace string) (rbac.Snapshot, error) {
	r := manifests{namespace: namespace, read: map[rbac.ObjectRef]manifest{}}
	for _, path := range paths {
		if err := r.path(path, stdin); err != nil {
			return rbac.Snapshot{}, err
		}
	}
	return r.set, nil
}

type manifests struct {
	namespace string
	set       rbac.Snapshot
	read      map[rbac.ObjectRef]manifest
}

type manifest struct {
	file   string
	object map[string]any
}

func (r *manifests) path(path string, stdin io.Reader) error {
	if path == "-" {
		return r.documents("standard input", stdin)
	}
	return filepath.WalkDir(path, func(file string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && file != path && strings.HasPrefix(d.Name(), "."): // such as .git
			return fs.SkipDir
		case d.IsDir() || file != path && !slices.Contains([]string{".yaml", ".yml", ".json"}, filepath.Ext(file)):
			return nil
		}
		f, err := os.Open(file) //nolint:gosec // G304: the path is an operator-supplied flag
		if err != nil {
			return err
		}
		defer f.Close()
		return r.documents(file, f)
	})
}

func (r *manifests) documents(file string, in io.Reader) error {
	dec := utilyaml.NewYAMLOrJSONDecoder(in, 4096)
	for {
		var doc any
		switch err := dec.Decode(&doc); {
		case errors.Is(err, io.EOF):
			return nil
		case err != nil:
			return fmt.Errorf("%s: %w; render a Helm chart or a Kustomize overlay first, and pass the result as a file or as -", file, err)
		}
		// A document that is no object, such as the list of an Ansible
		// playbook, is no manifest.
		if o, ok := doc.(map[string]any); ok {
			if err := r.object(file, &unstructured.Unstructured{Object: o}); err != nil {
				return fmt.Errorf("%s: %w", file, err)
			}
		}
	}
}

func (r *manifests) object(file string, o *unstructured.Unstructured) error {
	if o.IsList() && strings.HasSuffix(o.GetKind(), "List") {
		return o.EachListItem(func(item runtime.Object) error { return r.object(file, item.(*unstructured.Unstructured)) })
	}
	ref := rbac.ObjectRef{Kind: o.GetKind(), Name: o.GetName()}
	// Crossplane's provider for IAM, for one, has a kind Role as well.
	if o.GroupVersionKind().Group != rbacv1.GroupName {
		return nil
	}
	switch ref.Kind {
	case rbac.KindRole, rbac.KindRoleBinding:
		if o.GetNamespace() == "" {
			o.SetNamespace(r.namespace)
		}
		if ref.Namespace = o.GetNamespace(); ref.Namespace == "" {
			return fmt.Errorf("%s names no namespace: pass --namespace with the one it is applied to", ref)
		}
	case rbac.KindClusterRole, rbac.KindClusterRoleBinding:
		o.SetNamespace("")
	default:
		return nil
	}
	if ref.Name == "" {
		return fmt.Errorf("a %s has no metadata.name", ref.Kind)
	}
	if other, ok := r.read[ref]; ok {
		if !reflect.DeepEqual(other.object, o.Object) {
			return fmt.Errorf("%s is in %s too, and differs: pass only what is applied, such as the output of kustomize build", ref, other.file)
		}
		return nil
	}
	r.read[ref] = manifest{file, o.Object}
	raw, err := o.MarshalJSON()
	if err == nil {
		err = addObject(&r.set, nil, raw)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", ref, err)
	}
	return nil
}
