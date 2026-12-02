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

import java.time.Instant;
import java.util.Collections;

import jakarta.servlet.http.HttpSession;
import org.apache.cxf.fediz.core.RequestState;
import org.apache.cxf.fediz.core.config.FedizContext;
import org.apache.cxf.fediz.core.config.jaxb.ContextConfig;
import org.apache.cxf.fediz.core.processor.FedizResponse;
import org.apache.cxf.fediz.spring.FederationUser;
import org.apache.cxf.fediz.spring.authentication.ExpiredTokenException;
import org.apache.cxf.fediz.spring.authentication.FederationAuthenticationToken;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class FederationAuthenticationFilterTest {

    private static final String LOGIN_KEY = HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY;

    private final ContextConfig config = new ContextConfig();
    private final MockHttpServletResponse response = new MockHttpServletResponse();
    private FederationAuthenticationToken login;
    private AuthenticationException failure;

    @AfterEach
    public void cleanup() {
        SecurityContextHolder.clearContext();
    }

    /**
     * The login is saved to the session, without the SecurityContextHolderFilter doing so
     */
    @Test
    public void testLoginIsSavedToTheSession() throws Exception {
        login = createLogin(Instant.now().plusSeconds(300));
        MockHttpServletRequest request = createSignInRequest("state", "state");
        createFilter().doFilter(request, response, new MockFilterChain());

        assertNull(failure);
        SecurityContext saved = (SecurityContext)request.getSession(false).getAttribute(LOGIN_KEY);
        assertNotNull(saved);
        assertSame(login, saved.getAuthentication());
    }

    @Test
    public void testOtherState() throws Exception {
        login = createLogin(Instant.now().plusSeconds(300));
        for (String state : new String[] {"other", null}) {
            failure = null;
            MockHttpServletRequest request = createSignInRequest("state", state);
            createFilter().doFilter(request, response, new MockFilterChain());
            assertNotNull(failure);
            assertNull(request.getSession(false).getAttribute(LOGIN_KEY));
        }
        // No login going on
        failure = null;
        MockHttpServletRequest request = createSignInRequest(null, "state");
        createFilter().doFilter(request, response, new MockFilterChain());
        assertNotNull(failure);
        assertNull(request.getSession(false).getAttribute(LOGIN_KEY));
    }

    /**
     * The expired login is removed from the session, otherwise the next request is rejected again
     */
    @Test
    public void testExpiredLoginIsRemovedFromTheSession() throws Exception {
        config.setTokenExpirationValidation(true);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/app/secure");
        HttpSession session = request.getSession();
        setLogin(session, createLogin(Instant.now().minusSeconds(1)));
        MockFilterChain chain = new MockFilterChain();
        createFilter().doFilter(request, response, chain);

        assertInstanceOf(ExpiredTokenException.class, failure);
        assertNull(chain.getRequest());
        assertNull(session.getAttribute(LOGIN_KEY));
        assertNull(SecurityContextHolder.getContext().getAuthentication());
    }

    @Test
    public void testValidLoginIsKept() throws Exception {
        config.setTokenExpirationValidation(true);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/app/secure");
        HttpSession session = request.getSession();
        setLogin(session, createLogin(Instant.now().plusSeconds(300)));
        MockFilterChain chain = new MockFilterChain();
        createFilter().doFilter(request, response, chain);

        assertNull(failure);
        assertSame(request, chain.getRequest());
        assertNotNull(session.getAttribute(LOGIN_KEY));
    }

    @Test
    public void testExpiredLoginIsKeptWithoutValidation() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/app/secure");
        HttpSession session = request.getSession();
        setLogin(session, createLogin(Instant.now().minusSeconds(1)));
        MockFilterChain chain = new MockFilterChain();
        createFilter().doFilter(request, response, chain);

        assertNull(failure);
        assertSame(request, chain.getRequest());
    }

    @Test
    public void testDefaultUrl() throws Exception {
        for (String path : new String[] {"/j_spring_fediz_security_check/", "/j_spring_fediz_security_chec",
                                         "/secure/j_spring_fediz_security_check", "/"}) {
            MockHttpServletRequest request = new MockHttpServletRequest("POST", "/app" + path);
            request.setContextPath("/app");
            request.setServletPath(path);
            MockFilterChain chain = new MockFilterChain();
            createFilter().doFilter(request, response, chain);
            assertSame(request, chain.getRequest(), path);
        }
        assertNull(failure);
    }

    private FederationAuthenticationFilter createFilter() {
        FederationAuthenticationFilter filter = new FederationAuthenticationFilter();
        filter.setFederationConfig(new FederationLogoutFilterTest.TestFederationConfig(new FedizContext(config)));
        filter.setAuthenticationManager(authentication -> login);
        filter.setAuthenticationFailureHandler((request, resp, exception) -> failure = exception);
        return filter;
    }

    private static MockHttpServletRequest createSignInRequest(String savedState, String state) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/app/j_spring_fediz_security_check");
        request.setContextPath("/app");
        request.setServletPath("/j_spring_fediz_security_check");
        request.setParameter("wa", "wsignin1.0");
        if (state != null) {
            request.setParameter("wctx", state);
        }
        HttpSession session = request.getSession();
        if (savedState != null) {
            RequestState requestState = new RequestState();
            requestState.setState(savedState);
            session.setAttribute(FederationAuthenticationEntryPoint.SAVED_CONTEXT, requestState);
        }
        return request;
    }

    private static void setLogin(HttpSession session, FederationAuthenticationToken login) {
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(login);
        session.setAttribute(LOGIN_KEY, context);
        SecurityContextHolder.setContext(context);
        assertEquals(login, context.getAuthentication());
        assertTrue(login.isAuthenticated());
    }

    private static FederationAuthenticationToken createLogin(Instant expires) {
        FedizResponse fedizResponse = new FedizResponse("alice", "issuer", Collections.singletonList("User"),
            Collections.emptyList(), "audience", Instant.now(), expires, null, "id");
        FederationUser user = new FederationUser("alice", "N/A", Collections.emptyList(), null);
        return new FederationAuthenticationToken(user, "credentials", Collections.emptyList(), user, fedizResponse);
    }
}
