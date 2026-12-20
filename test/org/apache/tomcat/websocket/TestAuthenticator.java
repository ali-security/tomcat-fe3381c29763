/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.websocket;

import java.util.HashMap;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

/**
 * Tests for the websocket client {@link Authenticator}. Covers the security fix
 * for CVE-2026-42498 (the request method is now incorporated into the digest)
 * as well as the requirement that the fix is backwards compatible with existing
 * {@link Authenticator} implementations.
 */
public class TestAuthenticator {

    private static Map<String,Object> credentials() {
        Map<String,Object> userProperties = new HashMap<>();
        userProperties.put(Constants.WS_AUTHENTICATION_USER_NAME, "user");
        userProperties.put(Constants.WS_AUTHENTICATION_PASSWORD, "password");
        return userProperties;
    }

    /**
     * A third-party {@link Authenticator} that only implements the original
     * three argument {@code getAuthorization} method. It must continue to work
     * unchanged - in particular it must not be forced to implement the newer
     * four argument method, and the container must be able to invoke it through
     * that newer method.
     */
    private static class LegacyAuthenticator extends Authenticator {

        @Override
        public String getAuthorization(String requestUri, String wwwAuthenticate,
                Map<String, Object> userProperties) throws AuthenticationException {
            return "legacy " + requestUri;
        }

        @Override
        public String getSchemeName() {
            return "legacy";
        }
    }

    @Test
    public void testLegacyAuthenticatorViaNewMethod() throws Exception {
        Authenticator auth = new LegacyAuthenticator();
        // The four argument overload must delegate to the legacy three argument
        // implementation rather than requiring it to be overridden. If the four
        // argument method had been made abstract this class would not compile.
        Assert.assertEquals("legacy /path",
                auth.getAuthorization("GET", "/path", "Legacy realm=\"test\"", credentials()));
    }

    @Test
    public void testBasicAuthenticatorIgnoresMethod() throws Exception {
        Authenticator auth = new BasicAuthenticator();
        String challenge = "Basic realm=\"test\"";
        String viaNew = auth.getAuthorization("GET", "/path", challenge, credentials());
        String viaOld = auth.getAuthorization("/path", challenge, credentials());
        // Basic authentication does not depend on the request method so both
        // entry points must produce the same header.
        Assert.assertEquals(viaOld, viaNew);
        Assert.assertTrue(viaNew.contains("Basic "));
    }

    @Test
    public void testDigestAuthenticatorThreadsMethod() throws Exception {
        String challenge = "Digest realm=\"test\",nonce=\"abc123\",qop=\"auth\"";
        // The newer four argument method (which threads the request method into
        // the digest - the fix) must produce a valid Digest header for the
        // requested URI.
        String viaNew = new DigestAuthenticator()
                .getAuthorization("POST", "/path", challenge, credentials());
        Assert.assertTrue(viaNew.startsWith("Digest "));
        Assert.assertTrue(viaNew.contains("uri=\"/path\""));
        // The legacy three argument method must still work (it delegates to the
        // four argument method with the GET request method).
        String viaOld = new DigestAuthenticator()
                .getAuthorization("/path", challenge, credentials());
        Assert.assertTrue(viaOld.startsWith("Digest "));
        Assert.assertTrue(viaOld.contains("uri=\"/path\""));
    }

    @Test
    public void testDigestAuthenticatorOmitsNullOpaque() throws Exception {
        Authenticator auth = new DigestAuthenticator();
        // No opaque in the challenge: the generated header must omit the opaque
        // field rather than emitting the literal string "null".
        String challenge = "Digest realm=\"test\",nonce=\"abc123\",qop=\"auth\"";
        String header = auth.getAuthorization("GET", "/path", challenge, credentials());
        Assert.assertFalse(header.contains("opaque"));
    }
}
