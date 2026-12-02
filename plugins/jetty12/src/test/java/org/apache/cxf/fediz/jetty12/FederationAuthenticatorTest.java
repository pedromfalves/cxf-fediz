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

package org.apache.cxf.fediz.jetty12;

import java.io.IOException;
import java.net.CookieManager;
import java.net.HttpCookie;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.time.Instant;
import java.util.Collections;

import javax.security.auth.Subject;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.cxf.fediz.core.config.FedizContext;
import org.apache.cxf.fediz.core.processor.FedizRequest;
import org.apache.cxf.fediz.core.processor.FedizResponse;
import org.eclipse.jetty.ee11.servlet.ServletContextHandler;
import org.eclipse.jetty.ee11.servlet.ServletHolder;
import org.eclipse.jetty.ee11.servlet.security.ConstraintMapping;
import org.eclipse.jetty.ee11.servlet.security.ConstraintSecurityHandler;
import org.eclipse.jetty.security.Constraint;
import org.eclipse.jetty.security.UserIdentity;
import org.eclipse.jetty.security.UserPrincipal;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the FederationAuthenticator in Jetty. The tokens are validated by fediz-core, which is replaced here:
 * the token "User:60" is valid for 60 seconds and has the role "User".
 */
public class FederationAuthenticatorTest {

    private Server server;
    private String contextPath = "/app";
    private CookieManager cookies;
    private HttpClient client;

    @BeforeEach
    public void init() {
        newBrowser();
    }

    @AfterEach
    public void cleanup() throws Exception {
        if (server != null) {
            server.stop();
        }
    }

    @Test
    public void testLogin() throws Exception {
        start();
        HttpResponse<String> response = get("/secure/page?x=1");
        assertRedirectToIdp(response);
        String sessionId = getSessionId();

        response = signIn("/secure/page", getParameter(response, "wctx"), "User:60");
        assertEquals(302, response.statusCode());
        assertEquals(getUrl("/secure/page?x=1"), getLocation(response));
        // The session ID must change
        assertNotEquals(sessionId, getSessionId());

        assertEquals("GET x=1 user=alice", get("/secure/page?x=1").body());
        assertEquals("GET x=null user=alice", get("/secure/page").body());
        assertEquals(403, get("/secure/admin/page").statusCode());
    }

    @Test
    public void testRejectedToken() throws Exception {
        start();
        HttpResponse<String> response = get("/secure/page");
        assertEquals(403, signIn("/secure/page", getParameter(response, "wctx"), "invalid").statusCode());
        assertRedirectToIdp(get("/secure/page"));
    }

    @Test
    public void testOtherState() throws Exception {
        start();
        String wctx = getParameter(get("/secure/page"), "wctx");
        String sessionId = getSessionId();
        assertEquals(403, signIn("/secure/page", "other", "User:60").statusCode());
        assertEquals(403, signIn("/secure/page", null, "User:60").statusCode());
        // A rejected login does not touch the session, so that its ID still changes with the login
        assertEquals(sessionId, getSessionId());
        assertRedirectToIdp(get("/secure/page"));

        // A response to the login of another session
        newBrowser();
        assertEquals(403, signIn("/secure/page", wctx, "User:60").statusCode());
        get("/secure/page");
        assertEquals(403, signIn("/secure/page", wctx, "User:60").statusCode());
        assertRedirectToIdp(get("/secure/page"));
    }

    @Test
    public void testBadRequest() throws Exception {
        start();
        assertEquals(400, post("/secure/page", "wa=wsignin1.0").statusCode());
        assertEquals(400, get("/secure/page?wa=unknown").statusCode());
        assertEquals(400, post("/secure/page", "wa=%E0%80").statusCode());
        assertEquals(413, post("/secure/page", "x=" + "a".repeat(300000)).statusCode());
    }

    @Test
    public void testExpiredToken() throws Exception {
        start();
        login("User:1");
        assertEquals(200, get("/secure/page").statusCode());
        assertEquals("GET x=null user=alice", get("/open/page").body());
        Thread.sleep(1100);
        assertEquals("GET x=null user=null", get("/open/page").body());
        assertRedirectToIdp(get("/secure/page"));
    }

    @Test
    public void testLogout() throws Exception {
        for (String path : new String[] {"/app", "/"}) {
            contextPath = path;
            start();
            for (String logout : new String[] {"/secure/logout", "/secure/page?wa=wsignout1.0"}) {
                newBrowser();
                login("User:60");
                assertEquals(200, get("/secure/page").statusCode());
                HttpResponse<String> response = get(logout);
                assertEquals(302, response.statusCode());
                assertEquals("wsignout1.0", getParameter(response, "wa"), path + logout);
                assertRedirectToIdp(get("/secure/page"));
            }
            server.stop();
        }
    }

    @Test
    public void testSignOutCleanup() throws Exception {
        start();
        login("User:60");
        assertEquals(200, get("/secure/page?wa=wsignoutcleanup1.0").statusCode());
        assertRedirectToIdp(get("/secure/page"));
    }

    /**
     * Anybody can ask for the metadata, without a session being created
     */
    @Test
    public void testMetadata() throws Exception {
        start();
        HttpResponse<String> response = get("/FederationMetadata/2007-06/FederationMetadata.xml");
        assertEquals(200, response.statusCode());
        assertEquals("text/xml;charset=utf-8", response.headers().firstValue("Content-Type").orElse(null));
        assertTrue(response.body().contains("EntityDescriptor"));
        assertNull(getSessionId());

        assertEquals("GET x=null user=null", get("/open/page").body());
        assertNull(getSessionId());
    }

    /**
     * The page is not protected, but asks for the user
     */
    @Test
    public void testOpenPage() throws Exception {
        start();
        HttpResponse<String> response = get("/secure/page");
        response = signIn("/open/page", getParameter(response, "wctx"), "User:60");
        assertEquals("POST x=null user=null", response.body());
        assertRedirectToIdp(get("/secure/page"));

        newBrowser();
        login("User:60");
        assertEquals("GET x=null user=alice", get("/open/page").body());
        assertEquals("GET x=null user=alice", get("/open/page?wa=wsignout1.0").body());
        assertEquals("GET x=null user=alice", get("/open/page?wa=wsignoutcleanup1.0").body());
        assertEquals(200, get("/secure/page").statusCode());
    }

    /**
     * The page is not protected, but calls HttpServletRequest.authenticate
     */
    @Test
    public void testAuthenticate() throws Exception {
        start();
        HttpResponse<String> response = get("/open/authenticate");
        assertRedirectToIdp(response);
        response = signIn("/open/authenticate", getParameter(response, "wctx"), "User:60");
        assertEquals(302, response.statusCode());
        assertEquals(getUrl("/open/authenticate"), getLocation(response));
        assertEquals("GET x=null user=alice", get("/open/authenticate").body());
    }

    @Test
    public void testPost() throws Exception {
        start();
        HttpResponse<String> response = post("/secure/page?y=2", "x=%C3%A9");
        response = signIn("/secure/page", getParameter(response, "wctx"), "User:60");
        assertEquals(getUrl("/secure/page?y=2"), getLocation(response));
        assertEquals("POST x=\u00e9 user=alice", get("/secure/page?y=2").body());
        // Only once
        assertEquals("GET x=null user=alice", get("/secure/page?y=2").body());
        assertEquals("POST x=3 user=alice", post("/secure/page", "x=3").body());
    }

    /**
     * The roles must be checked for the original POST request, not just for the GET request of the redirect
     */
    @Test
    public void testPostWithoutRole() throws Exception {
        start();
        HttpResponse<String> response = post("/secure/adminpost/page", "x=1");
        assertRedirectToIdp(response);
        signIn("/secure/adminpost/page", getParameter(response, "wctx"), "User:60");
        assertEquals(403, get("/secure/adminpost/page").statusCode());
        assertEquals("GET x=null user=alice", get("/secure/adminpost/page").body());
        assertEquals(403, post("/secure/adminpost/page", "x=1").statusCode());

        newBrowser();
        response = post("/secure/adminpost/page", "x=1");
        signIn("/secure/adminpost/page", getParameter(response, "wctx"), "Admin:60");
        assertEquals("POST x=1 user=alice", get("/secure/adminpost/page").body());
    }

    /**
     * A new POST request is processed instead of the original one
     */
    @Test
    public void testOtherPost() throws Exception {
        start();
        HttpResponse<String> response = post("/secure/page", "x=1");
        signIn("/secure/page", getParameter(response, "wctx"), "User:60");
        assertEquals("POST x=2 user=alice", post("/secure/page", "x=2").body());
        assertEquals("GET x=null user=alice", get("/secure/page").body());
    }

    /**
     * The original POST request is only restored for its URL
     */
    @Test
    public void testPostOtherUrl() throws Exception {
        start();
        HttpResponse<String> response = post("/secure/page", "x=1");
        signIn("/secure/page", getParameter(response, "wctx"), "User:60");
        assertEquals("GET x=null user=alice", get("/secure/other").body());
        assertEquals("GET x=null user=alice", get("/secure/page?x").body().replace("x= ", "x=null "));
        assertEquals("POST x=1 user=alice", get("/secure/page").body());
    }

    @Test
    public void testUserIdentity() {
        FederationIdentityService service = new FederationIdentityService();
        FederationUserIdentity user = (FederationUserIdentity)service.newUserIdentity(
            new Subject(), new FederationUserPrincipal("alice", createResponse("User", null)), new String[] {"User"});
        assertTrue(user.isUserInRole("User"));
        assertFalse(user.isUserInRole("Admin"));
        assertFalse(user.isUserInRole(null));
        assertArrayEquals(new String[] {"User"}, user.getRoles());

        FederationLoginService loginService = new FederationLoginService("WSFED");
        assertTrue(loginService.validate(user));
        FedizResponse expired = createResponse("User", Instant.now().minusSeconds(1));
        Principal principal = new FederationUserPrincipal("alice", expired);
        assertFalse(loginService.validate(service.newUserIdentity(new Subject(), principal, new String[0])));

        // A login restored from a persisted session has no token
        assertNull(service.newUserIdentity(new Subject(), new UserPrincipal("alice", null), new String[] {"User"}));
        assertNull(loginService.login("alice", "password", null, null));
    }

    private void start() throws Exception {
        server = new Server();
        ServerConnector connector = new ServerConnector(server);
        connector.setHost("localhost");
        server.addConnector(connector);
        server.addBean(new TestLoginService());

        FederationAuthenticator authenticator = new FederationAuthenticator();
        authenticator.setConfigFile(getClass().getResource("/fediz_config.xml").getPath());

        ConstraintSecurityHandler security = new ConstraintSecurityHandler();
        security.setRealmName("WSFED");
        security.setAuthenticator(authenticator);
        addConstraint(security, "/secure/*", null, Constraint.ANY_USER);
        addConstraint(security, "/secure/admin/*", null, Constraint.from("Admin"));
        addConstraint(security, "/secure/adminpost/*", "GET", Constraint.ANY_USER);
        addConstraint(security, "/secure/adminpost/*", "POST", Constraint.from("Admin"));

        ServletContextHandler context =
            new ServletContextHandler(contextPath, ServletContextHandler.SESSIONS | ServletContextHandler.SECURITY);
        context.setSecurityHandler(security);
        context.addServlet(new ServletHolder(new TestServlet()), "/*");
        server.setHandler(context);
        server.start();
    }

    private static void addConstraint(ConstraintSecurityHandler security, String path, String method,
                                      Constraint constraint) {
        ConstraintMapping mapping = new ConstraintMapping();
        mapping.setPathSpec(path);
        mapping.setMethod(method);
        mapping.setConstraint(constraint);
        security.addConstraintMapping(mapping);
    }

    private void newBrowser() {
        cookies = new CookieManager();
        client = HttpClient.newBuilder().cookieHandler(cookies).build();
    }

    private void login(String token) throws Exception {
        HttpResponse<String> response = get("/secure/page");
        assertEquals(302, signIn("/secure/page", getParameter(response, "wctx"), token).statusCode());
    }

    private HttpResponse<String> signIn(String path, String wctx, String token) throws Exception {
        return post(path, "wa=wsignin1.0&wresult=" + token + (wctx == null ? "" : "&wctx=" + wctx));
    }

    private HttpResponse<String> get(String path) throws Exception {
        return client.send(HttpRequest.newBuilder(URI.create(getUrl(path))).build(),
                           HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> post(String path, String form) throws Exception {
        HttpRequest request = HttpRequest.newBuilder(URI.create(getUrl(path)))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(form)).build();
        return client.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private String getUrl(String path) {
        return "http://localhost:" + ((ServerConnector)server.getConnectors()[0]).getLocalPort()
            + ("/".equals(contextPath) ? "" : contextPath) + path;
    }

    private String getSessionId() {
        return cookies.getCookieStore().getCookies().stream().filter(c -> "JSESSIONID".equals(c.getName()))
            .map(HttpCookie::getValue).findFirst().orElse(null);
    }

    private static String getLocation(HttpResponse<String> response) {
        return response.headers().firstValue("Location").orElse("");
    }

    private static String getParameter(HttpResponse<String> response, String name) {
        for (String parameter : URI.create(getLocation(response)).getRawQuery().split("&")) {
            if (parameter.startsWith(name + "=")) {
                return URLDecoder.decode(parameter.substring(name.length() + 1), StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    private static void assertRedirectToIdp(HttpResponse<String> response) {
        assertEquals(302, response.statusCode());
        assertTrue(getLocation(response).startsWith("https://localhost/fediz-idp/federation?"));
        assertEquals("wsignin1.0", getParameter(response, "wa"));
        assertNotNull(getParameter(response, "wctx"));
    }

    private static FedizResponse createResponse(String role, Instant expires) {
        return new FedizResponse("alice", "issuer", Collections.singletonList(role), Collections.emptyList(),
                                 "audience", Instant.now(), expires, null, "id");
    }

    private static class TestLoginService extends FederationLoginService {

        TestLoginService() {
            super("WSFED");
        }

        @Override
        public UserIdentity login(String username, Object credentials, FedizContext config) {
            String[] token = ((FedizRequest)credentials).getResponseToken().split(":");
            if (token.length != 2) {
                return null;
            }
            FedizResponse response = createResponse(token[0], Instant.now().plusSeconds(Long.parseLong(token[1])));
            return getIdentityService().newUserIdentity(
                new Subject(), new FederationUserPrincipal("alice", response), new String[] {token[0]});
        }
    }

    private static final class TestServlet extends HttpServlet {

        private static final long serialVersionUID = 1L;

        @Override
        protected void service(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
            if (request.getRequestURI().endsWith("/open/authenticate") && !request.authenticate(response)) {
                return;
            }
            response.setCharacterEncoding("UTF-8");
            Principal user = request.getUserPrincipal();
            response.getWriter().print(request.getMethod() + " x=" + request.getParameter("x")
                                       + " user=" + (user == null ? null : user.getName()));
        }
    }
}
