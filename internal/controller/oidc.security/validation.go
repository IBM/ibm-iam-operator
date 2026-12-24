/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package oidcsecurity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	oidcsecurityv1 "github.com/IBM/ibm-iam-operator/api/oidc.security/v1"
)

const (
	// redirectURIAnnotationPrefix is the prefix of the annotations that OpenShift reads from a ServiceAccount to
	// determine the OAuth redirect URIs that are valid for it.
	redirectURIAnnotationPrefix = "serviceaccounts.openshift.io/oauth-redirecturi."
	// maxAnnotationNameLength is the maximum length of the name segment of an annotation key.
	maxAnnotationNameLength = 63
	// maxLoggedBodyBytes caps how much of a remote response body is ever logged.
	maxLoggedBodyBytes = 1024
)

// identifierRE is the allowlist for tenant-supplied values that are placed in the path of requests made with the
// operator's privileged credentials (OIDC client IDs and Zen instance IDs).
var identifierRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// validateIdentifier returns an error if value is not a safe identifier. The returned error never contains value.
func validateIdentifier(field, value string) error {
	if !identifierRE.MatchString(value) {
		return fmt.Errorf("%s must match %s", field, identifierRE.String())
	}
	return nil
}

// joinURLPath joins base and segments with "/", escaping every segment so it cannot alter the path structure or
// introduce a query string or fragment.
func joinURLPath(base string, segments ...string) string {
	parts := make([]string, 0, len(segments)+1)
	parts = append(parts, base)
	for _, segment := range segments {
		parts = append(parts, url.PathEscape(segment))
	}
	return strings.Join(parts, "/")
}

// validateRedirectURI returns an error if uri is not an absolute http(s) URL with a host.
func validateRedirectURI(uri string) error {
	if strings.IndexFunc(uri, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return fmt.Errorf("redirect URI contains whitespace or control characters")
	}
	parsed, err := url.Parse(uri)
	if err != nil {
		return fmt.Errorf("redirect URI is not a valid URL")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("redirect URI scheme must be http or https")
	}
	if parsed.Host == "" {
		return fmt.Errorf("redirect URI must have a host")
	}
	return nil
}

// validateClientSpecFields checks every tenant-supplied value on the Client that is later used in a privileged request
// or written to the platform-identity-provider ServiceAccount. The returned error never contains the invalid value.
func validateClientSpecFields(client *oidcsecurityv1.Client) error {
	if client.Spec.ClientId != "" {
		if err := validateIdentifier("clientId", client.Spec.ClientId); err != nil {
			return err
		}
	}
	if client.Spec.ZenInstanceId != "" {
		if err := validateIdentifier("zenInstanceId", client.Spec.ZenInstanceId); err != nil {
			return err
		}
	}
	for _, uri := range client.Spec.OidcLibertyClient.RedirectUris {
		if err := validateRedirectURI(uri); err != nil {
			return err
		}
	}
	return nil
}

// redirectAnnotationKey returns the key of the platform-identity-provider ServiceAccount annotation that holds the
// idx-th redirect URI of the Client with the given namespace and name. The key is qualified by namespace so Clients of
// the same name in different namespaces cannot overwrite each other. If the readable form would exceed the annotation
// name length limit, a hash of the namespace and name is used instead.
func redirectAnnotationKey(namespace, name string, idx int) string {
	suffix := namespace + "." + name + "." + strconv.Itoa(idx)
	if len(redirectURIAnnotationPrefix)-len("serviceaccounts.openshift.io/")+len(suffix) <= maxAnnotationNameLength {
		return redirectURIAnnotationPrefix + suffix
	}
	sum := sha256.Sum256([]byte(namespace + "/" + name))
	return redirectURIAnnotationPrefix + hex.EncodeToString(sum[:])[:12] + "." + strconv.Itoa(idx)
}

// legacyRedirectAnnotationKey returns the key that earlier versions used, which was not qualified by namespace.
func legacyRedirectAnnotationKey(name string, idx int) string {
	return redirectURIAnnotationPrefix + name + strconv.Itoa(idx)
}

// truncate caps s at maxLoggedBodyBytes so remote response bodies cannot flood logs.
func truncate(s string) string {
	if len(s) > maxLoggedBodyBytes {
		return s[:maxLoggedBodyBytes]
	}
	return s
}

// ownsIdentifier returns true if client is the owner of the value that get returns for it. When several Clients
// across the watched namespaces claim the same value, the oldest one (ties broken by namespace/name) is the owner.
// An empty value is never contested.
func (r *ClientReconciler) ownsIdentifier(ctx context.Context, client *oidcsecurityv1.Client, get func(*oidcsecurityv1.Client) string) (bool, error) {
	id := get(client)
	if id == "" {
		return true, nil
	}
	clients := &oidcsecurityv1.ClientList{}
	if err := r.List(ctx, clients); err != nil {
		return false, err
	}
	for i := range clients.Items {
		other := &clients.Items[i]
		if other.Namespace == client.Namespace && other.Name == client.Name {
			continue
		}
		if get(other) != id {
			continue
		}
		if isOlderClient(other, client) {
			return false, nil
		}
	}
	return true, nil
}

// isOlderClient returns true if a takes precedence over b.
func isOlderClient(a, b *oidcsecurityv1.Client) bool {
	if !a.CreationTimestamp.Equal(&b.CreationTimestamp) {
		return a.CreationTimestamp.Before(&b.CreationTimestamp)
	}
	return a.Namespace+"/"+a.Name < b.Namespace+"/"+b.Name
}

func clientIdOf(c *oidcsecurityv1.Client) string      { return c.Spec.ClientId }
func zenInstanceIdOf(c *oidcsecurityv1.Client) string { return c.Spec.ZenInstanceId }
