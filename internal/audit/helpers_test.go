package audit

import (
	authnv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func userInfo(name string, groups ...string) authnv1.UserInfo {
	return authnv1.UserInfo{Username: name, Groups: groups}
}

func impersonated(name, uid string, extra map[string][]string, groups ...string) *authnv1.UserInfo {
	u := &authnv1.UserInfo{Username: name, UID: uid, Groups: groups, Extra: map[string]authnv1.ExtraValue{}}
	for k, v := range extra {
		u.Extra[k] = v
	}
	return u
}

func statusCode(code int32) *metav1.Status { return &metav1.Status{Code: code} }
