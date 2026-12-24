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
	"net/url"
	"strings"
	"time"

	oidcsecurityv1 "github.com/IBM/ibm-iam-operator/api/oidc.security/v1"
	"github.com/IBM/ibm-iam-operator/internal/controller/common"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	fakeclient "sigs.k8s.io/controller-runtime/pkg/client/fake"
)

var _ = Describe("Client input validation and ownership", func() {
	Describe("#validateIdentifier", func() {
		DescribeTable("accepts and rejects values",
			func(value string, valid bool) {
				err := validateIdentifier("id", value)
				if valid {
					Expect(err).ToNot(HaveOccurred())
				} else {
					Expect(err).To(HaveOccurred())
					if len(value) > 4 {
						Expect(err.Error()).ToNot(ContainSubstring(value))
					}
				}
			},
			Entry("generated client ID", "abcdefghijklmnopqrstuvwxyz012345", true),
			Entry("with dot, dash, underscore", "my.client-id_1", true),
			Entry("128 characters", strings.Repeat("a", 128), true),
			Entry("empty", "", false),
			Entry("129 characters", strings.Repeat("a", 129), false),
			Entry("dot", ".", false),
			Entry("dot dot", "..", false),
			Entry("leading dash", "-abc", false),
			Entry("slash", "a/b", false),
			Entry("traversal", "../../x", false),
			Entry("backslash", `a\b`, false),
			Entry("query", "a?b=c", false),
			Entry("fragment", "a#b", false),
			Entry("percent encoding", "a%2fb", false),
			Entry("control byte", "a\x00b", false),
			Entry("newline", "ab\n", false),
			Entry("space", "a b", false),
		)
	})

	Describe("#joinURLPath", func() {
		It("escapes every segment", func() {
			joined := joinURLPath("https://idp.example:4500/idprovider", "v1", "a/b?c#d")
			Expect(joined).To(Equal("https://idp.example:4500/idprovider/v1/a%2Fb%3Fc%23d"))
			parsed, err := url.Parse(joined)
			Expect(err).ToNot(HaveOccurred())
			Expect(parsed.RawQuery).To(BeEmpty())
			Expect(parsed.Fragment).To(BeEmpty())
		})
	})

	Describe("#validateRedirectURI", func() {
		DescribeTable("accepts and rejects values",
			func(value string, valid bool) {
				if valid {
					Expect(validateRedirectURI(value)).To(Succeed())
				} else {
					Expect(validateRedirectURI(value)).ToNot(Succeed())
				}
			},
			Entry("https", "https://cpd.apps.example.com/auth/login/oidc/callback", true),
			Entry("http with port", "http://localhost:8080/cb", true),
			Entry("javascript scheme", "javascript:alert(1)", false),
			Entry("no scheme", "cpd.apps.example.com/cb", false),
			Entry("no host", "https:///cb", false),
			Entry("whitespace", "https://a.example.com/a b", false),
			Entry("control character", "https://a.example.com/\x01", false),
		)
	})

	Describe("#redirectAnnotationKey", func() {
		It("differs for same-named Clients in different namespaces", func() {
			Expect(redirectAnnotationKey("ns-a", "client", 0)).ToNot(Equal(redirectAnnotationKey("ns-b", "client", 0)))
		})

		It("differs from the legacy key", func() {
			Expect(redirectAnnotationKey("ns", "client", 0)).ToNot(Equal(legacyRedirectAnnotationKey("client", 0)))
		})

		It("is readable when it fits", func() {
			Expect(redirectAnnotationKey("ns", "client", 2)).To(Equal("serviceaccounts.openshift.io/oauth-redirecturi.ns.client.2"))
		})

		It("stays within the annotation name limit and is deterministic when names are long", func() {
			ns := strings.Repeat("n", 63)
			name := strings.Repeat("c", 200)
			key := redirectAnnotationKey(ns, name, 10)
			Expect(key).To(Equal(redirectAnnotationKey(ns, name, 10)))
			Expect(key).ToNot(Equal(redirectAnnotationKey(ns, name, 11)))
			Expect(key).ToNot(Equal(redirectAnnotationKey(ns, name+"d", 10)))
			Expect(len(strings.TrimPrefix(key, "serviceaccounts.openshift.io/"))).To(BeNumerically("<=", 63))
		})
	})

	Describe("#buildTokenPayload", func() {
		It("form-encodes credentials containing reserved characters", func() {
			password := []byte(`p&ss=w rd+%/é`)
			payload := buildTokenPayload("password", "username", []byte("cpadmin"), "password", password)
			values, err := url.ParseQuery(string(payload))
			Expect(err).ToNot(HaveOccurred())
			Expect(values).To(HaveLen(4))
			Expect(values.Get("scope")).To(Equal("openid"))
			Expect(values.Get("grant_type")).To(Equal("password"))
			Expect(values.Get("username")).To(Equal("cpadmin"))
			Expect(values.Get("password")).To(Equal(string(password)))
		})

		It("is allocated once even when every byte needs escaping", func() {
			secret := []byte(strings.Repeat("&", 50))
			payload := buildTokenPayload("cpclient_credentials", "client_id", []byte("id"), "client_secret", secret)
			Expect(strings.Count(string(payload), "%26")).To(Equal(50))
			Expect(&payload[:1][0]).To(BeIdenticalTo(&payload[:cap(payload)][0]))
			Expect(len(payload)).To(BeNumerically("<", cap(payload)))
		})
	})

	Describe("registration requests with unsafe identifiers", func() {
		It("fail before any request is built", func() {
			r := &ClientReconciler{}
			for _, id := range []string{"..", "a/b", "a?b", "a#b"} {
				client := &oidcsecurityv1.Client{Spec: oidcsecurityv1.ClientSpec{ClientId: id, ZenInstanceId: id}}
				_, err := r.getClientRegistration(context.Background(), client, "ns")
				Expect(err).To(HaveOccurred())
				_, err = r.deleteClientRegistration(context.Background(), client, "ns")
				Expect(err).To(HaveOccurred())
				_, err = r.getZenInstanceRegistration(context.Background(), client, "ns")
				Expect(err).To(HaveOccurred())
				Expect(r.unregisterZenInstance(context.Background(), client, "ns")).ToNot(Succeed())
				Expect(r.registerZenInstance(context.Background(), client, &ClientCredentials{}, "ns")).ToNot(Succeed())
			}
		})

		It("rejects an update when the Secret's CLIENT_ID differs from the Client's clientId", func() {
			scheme := runtime.NewScheme()
			Expect(corev1.AddToScheme(scheme)).To(Succeed())
			Expect(oidcsecurityv1.AddToScheme(scheme)).To(Succeed())
			secret := &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "s", Namespace: "tenant"},
				Data:       map[string][]byte{"CLIENT_ID": []byte("victim-client"), "CLIENT_SECRET": []byte("x")},
			}
			cl := fakeclient.NewClientBuilder().WithScheme(scheme).WithObjects(secret).Build()
			r := &ClientReconciler{Client: &common.FallbackClient{Client: cl, Reader: cl}}
			client := &oidcsecurityv1.Client{
				ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "tenant"},
				Spec:       oidcsecurityv1.ClientSpec{Secret: "s", ClientId: "my-client"},
			}
			_, err := r.updateClientRegistration(context.Background(), client, "ns")
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).To(ContainSubstring("does not match"))
		})
	})

	Describe("#ownsIdentifier", func() {
		var (
			r *ClientReconciler
			// The API serializes timestamps with second precision.
			now     = metav1.NewTime(time.Now().Truncate(time.Second))
			earlier = metav1.NewTime(time.Now().Add(-time.Hour).Truncate(time.Second))
		)

		newClient := func(namespace, name, clientId, zenId string, created metav1.Time) *oidcsecurityv1.Client {
			return &oidcsecurityv1.Client{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, CreationTimestamp: created},
				Spec:       oidcsecurityv1.ClientSpec{ClientId: clientId, ZenInstanceId: zenId},
			}
		}

		build := func(objs ...*oidcsecurityv1.Client) {
			scheme := runtime.NewScheme()
			Expect(oidcsecurityv1.AddToScheme(scheme)).To(Succeed())
			b := fakeclient.NewClientBuilder().WithScheme(scheme)
			for _, o := range objs {
				b = b.WithObjects(o)
			}
			cl := b.Build()
			r = &ClientReconciler{Client: &common.FallbackClient{Client: cl, Reader: cl}}
		}

		It("gives ownership of a clientId to the oldest Client only", func() {
			victim := newClient("tenant-a", "app", "shared-id", "", earlier)
			attacker := newClient("tenant-b", "app", "shared-id", "", now)
			build(victim, attacker)

			owns, err := r.ownsIdentifier(context.Background(), victim, clientIdOf)
			Expect(err).ToNot(HaveOccurred())
			Expect(owns).To(BeTrue())

			owns, err = r.ownsIdentifier(context.Background(), attacker, clientIdOf)
			Expect(err).ToNot(HaveOccurred())
			Expect(owns).To(BeFalse())
		})

		It("gives ownership of a zenInstanceId to the oldest Client only", func() {
			victim := newClient("tenant-a", "app", "id-a", "zen-1", earlier)
			attacker := newClient("tenant-b", "app", "id-b", "zen-1", now)
			build(victim, attacker)

			owns, err := r.ownsIdentifier(context.Background(), attacker, zenInstanceIdOf)
			Expect(err).ToNot(HaveOccurred())
			Expect(owns).To(BeFalse())
			owns, err = r.ownsIdentifier(context.Background(), victim, zenInstanceIdOf)
			Expect(err).ToNot(HaveOccurred())
			Expect(owns).To(BeTrue())
		})

		It("is deterministic when creation timestamps are equal", func() {
			a := newClient("tenant-a", "app", "shared-id", "", now)
			b := newClient("tenant-b", "app", "shared-id", "", now)
			build(a, b)

			ownsA, err := r.ownsIdentifier(context.Background(), a, clientIdOf)
			Expect(err).ToNot(HaveOccurred())
			ownsB, err := r.ownsIdentifier(context.Background(), b, clientIdOf)
			Expect(err).ToNot(HaveOccurred())
			Expect(ownsA).ToNot(Equal(ownsB))
		})

		It("does not contest different or empty identifiers", func() {
			a := newClient("tenant-a", "app", "id-a", "", earlier)
			b := newClient("tenant-b", "app", "id-b", "", now)
			c := newClient("tenant-c", "app", "", "", now)
			build(a, b, c)

			for _, cr := range []*oidcsecurityv1.Client{a, b, c} {
				owns, err := r.ownsIdentifier(context.Background(), cr, clientIdOf)
				Expect(err).ToNot(HaveOccurred())
				Expect(owns).To(BeTrue())
			}
		})

		It("lets a Client take over once the older Client is gone", func() {
			attacker := newClient("tenant-b", "app", "shared-id", "", now)
			build(attacker)
			owns, err := r.ownsIdentifier(context.Background(), attacker, clientIdOf)
			Expect(err).ToNot(HaveOccurred())
			Expect(owns).To(BeTrue())
		})
	})
})
