/**
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.cxf.fediz.spring.web;

import org.apache.cxf.fediz.core.config.FedizContext;
import org.apache.cxf.fediz.core.config.jaxb.ContextConfig;
import org.apache.cxf.fediz.spring.FederationConfig;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class FederationLogoutFilterTest {

    @Test
    public void testLogoutUrl() {
        for (String contextPath : new String[] {"/app", ""}) {
            assertTrue(requiresLogout("/secure/logout", contextPath, "/secure/logout"));
            assertFalse(requiresLogout("/secure/logout", contextPath, "/secure/logout/"));
            assertFalse(requiresLogout("/secure/logout", contextPath, "/secure/logout/other"));
            assertFalse(requiresLogout("/secure/logout", contextPath, "/secure/logou"));
            assertFalse(requiresLogout("/secure/logout", contextPath, "/secure/LOGOUT"));
            assertFalse(requiresLogout("/secure/logout", contextPath, "/other/secure/logout"));
            assertFalse(requiresLogout("/secure/logout", contextPath, "/"));
            // The default logout URL of Spring Security
            assertFalse(requiresLogout("/secure/logout", contextPath, "/logout"));
        }
        assertFalse(requiresLogout("/secure/logout", "", "/app/secure/logout"));
    }

    @Test
    public void testLogoutUrlPattern() {
        assertTrue(requiresLogout("/secure/*/logout", "/app", "/secure/a/logout"));
        assertFalse(requiresLogout("/secure/*/logout", "/app", "/secure/a/b/logout"));
        assertTrue(requiresLogout("/logout/**", "/app", "/logout/a/b"));
        assertFalse(requiresLogout("/logout/**", "/app", "/secure/logout"));
    }

    /**
     * A logout URL without a leading slash does not match anything, and does not fail the request
     */
    @Test
    public void testLogoutUrlWithoutLeadingSlash() {
        assertFalse(requiresLogout("secure/logout", "/app", "/secure/logout"));
        assertFalse(requiresLogout("secure/logout", "/app", "/index.html"));
        assertFalse(requiresLogout("logout", "/app", "/logout"));
    }

    @Test
    public void testNoLogoutUrl() {
        assertFalse(requiresLogout(null, "/app", "/logout"));
        assertFalse(requiresLogout("", "/app", "/logout"));
        assertFalse(requiresLogout("", "/app", "/"));
    }

    @Test
    public void testAction() {
        FederationLogoutFilter filter = createFilter("/secure/logout");
        for (String action : new String[] {"wsignout1.0", "wsignoutcleanup1.0"}) {
            MockHttpServletRequest request = createRequest("/app", "/index.html");
            request.setParameter("wa", action);
            assertTrue(filter.requiresLogout(request, new MockHttpServletResponse()));
        }
        MockHttpServletRequest request = createRequest("/app", "/index.html");
        request.setParameter("wa", "wsignin1.0");
        assertFalse(filter.requiresLogout(request, new MockHttpServletResponse()));
    }

    private static boolean requiresLogout(String logoutUrl, String contextPath, String path) {
        return createFilter(logoutUrl).requiresLogout(createRequest(contextPath, path), new MockHttpServletResponse());
    }

    private static MockHttpServletRequest createRequest(String contextPath, String path) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", contextPath + path);
        request.setContextPath(contextPath);
        request.setServletPath(path);
        return request;
    }

    private static FederationLogoutFilter createFilter(String logoutUrl) {
        ContextConfig config = new ContextConfig();
        config.setLogoutURL(logoutUrl);
        FederationLogoutFilter filter =
            new FederationLogoutFilter((request, response, authentication) -> { }, new SecurityContextLogoutHandler());
        filter.setFederationConfig(new TestFederationConfig(new FedizContext(config)));
        return filter;
    }

    @Test
    public void testFederationConfigIsMandatory() throws Exception {
        FederationLogoutFilter filter =
            new FederationLogoutFilter((request, response, authentication) -> { }, new SecurityContextLogoutHandler());
        assertThrows(IllegalArgumentException.class, filter::afterPropertiesSet);
        filter.setFederationConfig(new TestFederationConfig(null));
        filter.afterPropertiesSet();

        FederationLogoutSuccessHandler handler = new FederationLogoutSuccessHandler();
        assertThrows(IllegalArgumentException.class, handler::afterPropertiesSet);
        handler.setFederationConfig(new TestFederationConfig(null));
        handler.afterPropertiesSet();
    }

    static class TestFederationConfig implements FederationConfig {
        private final FedizContext context;

        TestFederationConfig(FedizContext context) {
            this.context = context;
        }

        @Override
        public java.util.List<FedizContext> getFedizContextList() {
            return java.util.Collections.singletonList(context);
        }

        @Override
        public FedizContext getFedizContext(String contextName) {
            return context;
        }

        @Override
        public FedizContext getFedizContext() {
            return context;
        }
    }
}
