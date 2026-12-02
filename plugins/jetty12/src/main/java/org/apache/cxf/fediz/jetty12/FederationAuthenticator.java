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

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.UnsupportedEncodingException;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Map.Entry;
import java.util.concurrent.CompletionException;
import java.util.function.Function;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.xml.bind.JAXBException;
import org.apache.cxf.fediz.core.FederationConstants;
import org.apache.cxf.fediz.core.RequestState;
import org.apache.cxf.fediz.core.SAMLSSOConstants;
import org.apache.cxf.fediz.core.config.FederationProtocol;
import org.apache.cxf.fediz.core.config.FedizConfigurator;
import org.apache.cxf.fediz.core.config.FedizContext;
import org.apache.cxf.fediz.core.config.SAMLProtocol;
import org.apache.cxf.fediz.core.exception.ProcessingException;
import org.apache.cxf.fediz.core.metadata.MetadataDocumentHandler;
import org.apache.cxf.fediz.core.processor.FedizProcessor;
import org.apache.cxf.fediz.core.processor.FedizProcessorFactory;
import org.apache.cxf.fediz.core.processor.FedizRequest;
import org.apache.cxf.fediz.core.processor.RedirectionResponse;
import org.apache.wss4j.common.util.DOM2Writer;
import org.eclipse.jetty.ee11.servlet.ServletContextRequest;
import org.eclipse.jetty.ee11.servlet.ServletCoreRequest;
import org.eclipse.jetty.http.HttpException;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpStatus;
import org.eclipse.jetty.io.Content;
import org.eclipse.jetty.security.AuthenticationState;
import org.eclipse.jetty.security.Constraint;
import org.eclipse.jetty.security.SecurityHandler;
import org.eclipse.jetty.security.ServerAuthException;
import org.eclipse.jetty.security.UserIdentity;
import org.eclipse.jetty.security.authentication.LoginAuthenticator;
import org.eclipse.jetty.security.authentication.SessionAuthentication;
import org.eclipse.jetty.server.Context;
import org.eclipse.jetty.server.FormFields;
import org.eclipse.jetty.server.Request;
import org.eclipse.jetty.server.Response;
import org.eclipse.jetty.server.Session;
import org.eclipse.jetty.server.handler.ContextHandler;
import org.eclipse.jetty.util.Callback;
import org.eclipse.jetty.util.Fields;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Federation Authenticator.
 * <p>
 * This authenticator redirects unauthenticated requests to an Identity Provider, which uses any kind of
 * mechanism to authenticate the user, by sending a WS-Federation or SAML SSO SignIn request.
 * </p>
 * <p>
 * FederationAuthenticator uses {@link SessionAuthentication} to wrap the authentication results so that they
 * are associated with the session.
 * </p>
 */
public class FederationAuthenticator extends LoginAuthenticator {

    public static final String J_URI = "org.eclipse.jetty.security.form_URI";
    public static final String J_POST = "org.eclipse.jetty.security.form_POST";
    public static final String J_CONTEXT = "org.eclipse.jetty.security.form_CONTEXT";

    private static final Logger LOG = LoggerFactory.getLogger(FederationAuthenticator.class);

    private static final String SECURITY_TOKEN_ATTR = "org.apache.fediz.SECURITY_TOKEN";

    private String configFile;
    private FedizConfigurator configurator;
    private String encoding = "UTF-8";

    public FederationAuthenticator() {
    }

    @Override
    public void setConfiguration(Configuration configuration) {
        super.setConfiguration(configuration);
        // is called after the bean setting -> do initialization here
        LOG.debug("{}", configuration.getParameterNames());
        try {
            File f = new File(getConfigFile());
            String jettyBase = getJettyBase();
            if (!f.exists() && jettyBase != null) {
                f = new File(jettyBase, getConfigFile());
            }
            configurator = new FedizConfigurator();
            configurator.loadConfig(f);
            LOG.debug("Fediz configuration read from {}", f.getAbsolutePath());
        } catch (JAXBException | IOException e) {
            throw new IllegalStateException("Failed to load Fediz configuration", e);
        }
    }

    @Override
    public String getAuthenticationType() {
        return FederationConstants.WSFED_METHOD;
    }

    public String getConfigFile() {
        return configFile;
    }

    public void setConfigFile(String configFile) {
        this.configFile = configFile;
    }

    public String getEncoding() {
        return encoding;
    }

    public void setEncoding(String encoding) {
        this.encoding = encoding;
    }

    /**
     * Jetty only calls the authenticator for protected resources. The metadata document is available to everybody,
     * so make sure that {@link #validateRequest(Request, Response, Callback)} is called for it.
     */
    @Override
    public Constraint.Authorization getConstraintAuthentication(String pathInContext,
                                                                Constraint.Authorization existing,
                                                                Function<Boolean, Session> getSession) {
        Constraint.Authorization authorization =
            super.getConstraintAuthentication(pathInContext, existing, getSession);
        if (authorization == Constraint.Authorization.ALLOWED || authorization == Constraint.Authorization.INHERIT) {
            String contextName = getContextName(ContextHandler.getCurrentContext());
            if (isMetadataRequest(contextName, pathInContext, getContextConfiguration(contextName))) {
                return Constraint.Authorization.ANY_USER;
            }
        }
        return authorization;
    }

    @Override
    public AuthenticationState validateRequest(Request request, Response response, Callback callback)
        throws ServerAuthException {

        String contextName = getContextName(request.getContext());
        FedizContext fedConfig = getContextConfiguration(contextName);

        if (AuthenticationState.Deferred.isDeferred(response)) {
            // The application asks for the user of a resource that is not protected. No response can be sent,
            // so do not process any SignIn or SignOut request here.
            return getCachedAuthentication(request.getSession(false), fedConfig);
        }

        HttpServletRequest httpRequest = getHttpServletRequest(request);
        if (httpRequest == null) {
            LOG.debug("There is no servlet for {}", request);
            return AuthenticationState.writeError(request, response, callback, HttpStatus.FORBIDDEN_403);
        }

        if (isMetadataRequest(contextName, Request.getPathInContext(request), fedConfig)) {
            return handleMetadataRequest(request, response, callback, httpRequest, fedConfig);
        }

        try {
            httpRequest.setCharacterEncoding(this.encoding);
        } catch (UnsupportedEncodingException ex) {
            LOG.warn("Unsupported encoding '{}'", this.encoding, ex);
        }

        final Fields parameters;
        try {
            parameters = getParameters(request);
        } catch (CompletionException | IllegalArgumentException | IllegalStateException ex) {
            LOG.debug("Failed to read the parameters of the request", ex);
            return AuthenticationState.writeError(request, response, callback, getStatus(ex));
        }

        // Handle a request for authentication.
        String action = parameters.getValue(FederationConstants.PARAM_ACTION);
        if (isSignInRequest(parameters, fedConfig)) {
            return handleSignInRequest(request, response, callback, httpRequest, parameters, fedConfig);
        } else if (FederationConstants.ACTION_SIGNOUT_CLEANUP.equals(action)) {
            return handleSignOutCleanup(request, response, callback);
        } else if (!FederationConstants.ACTION_SIGNOUT.equals(action) && action != null) {
            LOG.warn("Not supported action found in parameter wa: {}", action);
            return AuthenticationState.writeError(request, response, callback, HttpStatus.BAD_REQUEST_400);
        }

        // Look for cached authentication
        Session session = request.getSession(false);
        AuthenticationState authentication = getCachedAuthentication(session, fedConfig);
        if (authentication != null) {
            if (isLogoutRequest(request, action, contextName, fedConfig)) {
                session.invalidate();
                return signOutRedirectToIssuer(request, response, callback, httpRequest, fedConfig);
            }
            return resumeRequest(request, response, callback, httpRequest, session, authentication);
        }

        // if we can't send challenge
        if (response.isCommitted()) {
            LOG.debug("auth deferred");
            return null;
        }

        session = request.getSession(true);
        saveRequest(request, httpRequest, session);
        return signInRedirectToIssuer(request, response, callback, httpRequest, session, fedConfig);
    }

    private AuthenticationState handleMetadataRequest(Request request, Response response, Callback callback,
                                                      HttpServletRequest httpRequest, FedizContext fedConfig) {
        LOG.debug("Metadata document requested");
        final String metadata;
        try {
            FedizProcessor wfProc = FedizProcessorFactory.newFedizProcessor(fedConfig.getProtocol());
            metadata = DOM2Writer.nodeToString(wfProc.getMetaData(httpRequest, fedConfig));
        } catch (Exception ex) {
            LOG.error("Failed to get metadata document: {}", ex.getMessage());
            return AuthenticationState.writeError(request, response, callback,
                                                  HttpStatus.INTERNAL_SERVER_ERROR_500);
        }
        response.getHeaders().put(HttpHeader.CONTENT_TYPE, "text/xml;charset=utf-8");
        Content.Sink.write(response, true, metadata, callback);
        return AuthenticationState.SEND_SUCCESS;
    }

    private AuthenticationState handleSignInRequest(Request request, Response response, Callback callback,
                                                    HttpServletRequest httpRequest, Fields parameters,
                                                    FedizContext fedConfig) {
        LOG.debug("SignIn request found");

        String responseToken = getResponseToken(parameters, fedConfig);
        if (responseToken == null) {
            LOG.debug("SignIn request must contain a response token from the IdP");
            return AuthenticationState.writeError(request, response, callback, HttpStatus.BAD_REQUEST_400);
        }

        // Check the context first: the response must belong to a SignIn request of this session
        Session session = request.getSession(false);
        RequestState savedRequestState = session == null ? null : (RequestState)session.getAttribute(J_CONTEXT);
        String receivedContext = getState(parameters);
        if (savedRequestState == null || !savedRequestState.getState().equals(receivedContext)) {
            LOG.warn("The received wctx/RelayState parameter does not match the saved value");
            return AuthenticationState.writeError(request, response, callback, HttpStatus.FORBIDDEN_403);
        }

        FedizRequest wfReq = new FedizRequest();
        wfReq.setAction(parameters.getValue(FederationConstants.PARAM_ACTION));
        wfReq.setResponseToken(responseToken);
        wfReq.setState(receivedContext);
        wfReq.setRequest(httpRequest);
        wfReq.setRequestState(savedRequestState);
        wfReq.setCerts((X509Certificate[])httpRequest.getAttribute("jakarta.servlet.request.X509Certificate"));

        FederationLoginService fedLoginService = (FederationLoginService)getLoginService();
        UserIdentity user = fedLoginService.login(null, wfReq, fedConfig);
        if (user == null) {
            // not authenticated
            LOG.debug("WSFED authentication FAILED");
            return AuthenticationState.writeError(request, response, callback, HttpStatus.FORBIDDEN_403);
        }

        // Change the session ID
        updateSession(request, response);

        final String uri;
        synchronized (session) {
            session.setAttribute(SessionAuthentication.AUTHENTICATED_ATTRIBUTE,
                                 newSessionAuthentication(getAuthenticationType(), user, null));
            session.setAttribute(SECURITY_TOKEN_ATTR, ((FederationUserIdentity)user).getToken());

            // Redirect to original request
            String savedUri = (String)session.getAttribute(J_URI);
            uri = savedUri == null || savedUri.isEmpty() ? getContextName(request.getContext()) : savedUri;
        }

        boolean cookiesInUse = request.getHeaders().contains(HttpHeader.COOKIE);
        sendRedirect(request, response, callback, session.encodeURI(request, uri, cookiesInUse));
        return new FederationAuthentication(getAuthenticationType(), user);
    }

    private AuthenticationState handleSignOutCleanup(Request request, Response response, Callback callback) {
        LOG.debug("SignOutCleanup request found");
        LOG.debug("SignOutCleanup action...");
        Session session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }

        byte[] image = new byte[0];
        try (InputStream inputStream = this.getClass().getClassLoader().getResourceAsStream("logout.jpg")) {
            if (inputStream == null) {
                LOG.warn("Could not write logout.jpg");
            } else {
                image = inputStream.readAllBytes();
                response.getHeaders().put(HttpHeader.CONTENT_TYPE, "image/jpeg");
            }
        } catch (IOException ex) {
            LOG.warn("Could not write logout.jpg", ex);
        }
        response.write(true, ByteBuffer.wrap(image), callback);
        return AuthenticationState.SEND_SUCCESS;
    }

    /**
     * @return the login of the session, null if there is none or if its token has expired
     */
    private AuthenticationState getCachedAuthentication(Session session, FedizContext fedConfig) {
        if (session == null) {
            return null;
        }
        Object authentication = session.getAttribute(SessionAuthentication.AUTHENTICATED_ATTRIBUTE);
        if (!(authentication instanceof AuthenticationState.Succeeded)) {
            return null;
        }
        // Has authentication been revoked?
        if (isTokenExpired(fedConfig, ((AuthenticationState.Succeeded)authentication).getUserIdentity())) {
            session.removeAttribute(SessionAuthentication.AUTHENTICATED_ATTRIBUTE);
            return null;
        }
        return (AuthenticationState)authentication;
    }

    private boolean isLogoutRequest(Request request, String action, String contextName, FedizContext fedConfig) {
        if (FederationConstants.ACTION_SIGNOUT.equals(action)) {
            return true;
        }
        String logoutUrl = fedConfig.getLogoutURL();
        String contextPath = "/".equals(contextName) ? "" : contextName;
        return logoutUrl != null && !logoutUrl.isEmpty()
            && (contextPath + logoutUrl).equals(request.getHttpURI().getPath());
    }

    /**
     * Remember the current request, to get back to it after the login
     */
    private void saveRequest(Request request, HttpServletRequest httpRequest, Session session) {
        synchronized (session) {
            // But only if it is not set already, or we save every uri that leads to a login form redirect
            if (session.getAttribute(J_URI) == null) {
                session.setAttribute(J_URI, getRequestUri(httpRequest));
                session.removeAttribute(J_POST);
                if (HttpMethod.POST.is(request.getMethod()) && FormFields.getFormEncodedCharset(request) != null) {
                    // The parameters were already read, see getParameters
                    session.setAttribute(J_POST, new Fields(FormFields.getFields(request)));
                }
            }
        }
    }

    /**
     * Called for the first request after the login. If this is the retry of an original POST request then restore
     * its method and parameters.
     */
    private AuthenticationState resumeRequest(Request request, Response response, Callback callback,
                                              HttpServletRequest httpRequest, Session session,
                                              AuthenticationState authentication) throws ServerAuthException {
        final Fields postParameters;
        synchronized (session) {
            Object uri = session.getAttribute(J_URI);
            Object post = session.getAttribute(J_POST);
            if (uri == null || post != null && !uri.equals(getRequestUri(httpRequest))) {
                return authentication;
            }
            session.removeAttribute(J_URI);
            session.removeAttribute(J_POST);
            if (!(post instanceof Fields) || !HttpMethod.GET.is(request.getMethod())
                || request instanceof ServletCoreRequest) {
                return authentication;
            }
            postParameters = (Fields)post;
        }

        // Jetty has looked up the security constraints of the GET request. Start again with the POST request,
        // as it might need other roles.
        Request postRequest = new Request.Wrapper(request) {
            @Override
            public String getMethod() {
                return HttpMethod.POST.asString();
            }
        };
        FormFields.setFields(postRequest, postParameters);
        try {
            if (!SecurityHandler.getCurrentSecurityHandler().handle(postRequest, response, callback)) {
                Response.writeError(postRequest, response, callback, HttpStatus.NOT_FOUND_404);
            }
        } catch (Exception ex) {
            throw new ServerAuthException(ex);
        }
        return AuthenticationState.SEND_SUCCESS;
    }

    private boolean isTokenExpired(FedizContext fedConfig, UserIdentity userIdentity) {
        if (fedConfig.isDetectExpiredTokens()) {
            if (!(userIdentity instanceof FederationUserIdentity)) {
                LOG.warn("UserIdentity must be instance of FederationUserIdentity");
                throw new IllegalStateException("UserIdentity must be instance of FederationUserIdentity");
            }
            Instant tokenExpires = ((FederationUserIdentity)userIdentity).getExpiryDate();
            if (tokenExpires == null) {
                LOG.debug("Token doesn't expire");
                return false;
            }

            if (Instant.now().isAfter(tokenExpires)) {
                LOG.warn("Token already expired. Clean up and redirect");
                return true;
            }
        }

        return false;
    }

    private static boolean isMetadataRequest(String contextName, String pathInContext, FedizContext fedConfig) {
        String contextPath = "/".equals(contextName) ? "" : contextName;
        return (contextPath + pathInContext).contains(MetadataDocumentHandler.getMetadataURI(fedConfig));
    }

    private static boolean isSignInRequest(Fields parameters, FedizContext fedConfig) {
        if (fedConfig.getProtocol() instanceof FederationProtocol) {
            return FederationConstants.ACTION_SIGNIN.equals(parameters.getValue(FederationConstants.PARAM_ACTION));
        }
        return fedConfig.getProtocol() instanceof SAMLProtocol
            && parameters.getValue(SAMLSSOConstants.SAML_RESPONSE) != null;
    }

    private static String getResponseToken(Fields parameters, FedizContext fedConfig) {
        if (fedConfig.getProtocol() instanceof FederationProtocol) {
            return parameters.getValue(FederationConstants.PARAM_RESULT);
        } else if (fedConfig.getProtocol() instanceof SAMLProtocol) {
            return parameters.getValue(SAMLSSOConstants.SAML_RESPONSE);
        }
        return null;
    }

    private static String getState(Fields parameters) {
        if (parameters.getValue(FederationConstants.PARAM_CONTEXT) != null) {
            return parameters.getValue(FederationConstants.PARAM_CONTEXT);
        }
        return parameters.getValue(SAMLSSOConstants.RELAY_STATE);
    }

    /**
     * Read the parameters with the Jetty API. If they were read with the Servlet API then they would be cached there,
     * and {@link #resumeRequest} could not restore the parameters of the original request.
     */
    private Fields getParameters(Request request) {
        Fields queryParameters = Request.extractQueryParameters(request);
        if (FormFields.getFormEncodedCharset(request) == null) {
            return queryParameters;
        }
        // This keeps the parameters in the request, for the application
        return Fields.combine(queryParameters,
                              FormFields.getFields(request, request, Charset.forName(encoding), -1, -1));
    }

    private static int getStatus(Throwable ex) {
        for (Throwable cause = ex; cause != null; cause = cause.getCause()) {
            if (cause instanceof HttpException) {
                return ((HttpException)cause).getCode();
            }
        }
        return HttpStatus.BAD_REQUEST_400;
    }

    private static String getRequestUri(HttpServletRequest httpRequest) {
        StringBuffer buf = httpRequest.getRequestURL();
        if (httpRequest.getQueryString() != null) {
            buf.append('?').append(httpRequest.getQueryString());
        }
        return buf.toString();
    }

    private static HttpServletRequest getHttpServletRequest(Request request) {
        if (request instanceof ServletCoreRequest) {
            // The application has called HttpServletRequest.authenticate
            return ((ServletCoreRequest)request).getServletRequest();
        }
        ServletContextRequest servletContextRequest = Request.asInContext(request, ServletContextRequest.class);
        return servletContextRequest == null ? null : servletContextRequest.getServletApiRequest();
    }

    /**
     * Called to redirect sign-in to the IDP/Issuer
     */
    protected AuthenticationState signInRedirectToIssuer(Request request, Response response, Callback callback,
                                                         HttpServletRequest httpRequest, Session session,
                                                         FedizContext fedConfig) {
        FedizProcessor processor = FedizProcessorFactory.newFedizProcessor(fedConfig.getProtocol());
        try {
            RedirectionResponse redirectionResponse = processor.createSignInRequest(httpRequest, fedConfig);
            if (redirectionResponse.getRedirectionURL() != null) {
                synchronized (session) {
                    session.setAttribute(J_CONTEXT, redirectionResponse.getRequestState());
                }
                return redirectToIssuer(request, response, callback, redirectionResponse);
            }
            LOG.warn("Failed to create SignInRequest.");
        } catch (ProcessingException ex) {
            LOG.warn("Failed to create SignInRequest: {}", ex.getMessage());
        }
        return AuthenticationState.writeError(request, response, callback, HttpStatus.INTERNAL_SERVER_ERROR_500);
    }

    /**
     * Called to redirect sign-out to the IDP/Issuer
     */
    protected AuthenticationState signOutRedirectToIssuer(Request request, Response response, Callback callback,
                                                          HttpServletRequest httpRequest, FedizContext fedConfig) {
        FedizProcessor processor = FedizProcessorFactory.newFedizProcessor(fedConfig.getProtocol());
        try {
            RedirectionResponse redirectionResponse =
                processor.createSignOutRequest(httpRequest, null, fedConfig); //TODO
            if (redirectionResponse.getRedirectionURL() != null) {
                return redirectToIssuer(request, response, callback, redirectionResponse);
            }
            LOG.warn("Failed to create SignOutRequest.");
        } catch (ProcessingException ex) {
            LOG.warn("Failed to create SignOutRequest: {}", ex.getMessage());
        }
        return AuthenticationState.writeError(request, response, callback, HttpStatus.INTERNAL_SERVER_ERROR_500);
    }

    private static AuthenticationState redirectToIssuer(Request request, Response response, Callback callback,
                                                        RedirectionResponse redirectionResponse) {
        for (Entry<String, String> entry : redirectionResponse.getHeaders().entrySet()) {
            response.getHeaders().add(entry.getKey(), entry.getValue());
        }
        sendRedirect(request, response, callback, redirectionResponse.getRedirectionURL());
        return AuthenticationState.CHALLENGE;
    }

    private static void sendRedirect(Request request, Response response, Callback callback, String location) {
        Response.sendRedirect(request, response, callback, HttpStatus.MOVED_TEMPORARILY_302, location, true);
    }

    private static String getContextName(Context context) {
        String contextPath = context.getContextPath();
        return contextPath == null || contextPath.isEmpty() ? "/" : contextPath;
    }

    private FedizContext getContextConfiguration(String contextName) {
        if (configurator == null) {
            throw new IllegalStateException("No Fediz configuration available");
        }
        FedizContext config = configurator.getFedizContext(contextName);
        if (config == null) {
            throw new IllegalStateException("No Fediz configuration for context :" + contextName);
        }

        String jettyBase = getJettyBase();
        if (jettyBase != null) {
            config.setRelativePath(jettyBase);
        }
        return config;
    }

    /**
     * @return the directory of the Jetty instance, null if Jetty is embedded
     */
    private static String getJettyBase() {
        String jettyBase = System.getProperty("jetty.base");
        if (jettyBase == null || jettyBase.isEmpty()) {
            jettyBase = System.getProperty("jetty.home");
        }
        return jettyBase == null || jettyBase.isEmpty() ? null : jettyBase;
    }

    /**
     * This Authentication represents a just completed Federation authentication. Subsequent requests from the same
     * user are authenticated by the presence of a {@link SessionAuthentication} instance in their session.
     */
    public static class FederationAuthentication extends UserAuthenticationSent {

        private static final long serialVersionUID = 1L;

        public FederationAuthentication(String method, UserIdentity userIdentity) {
            super(method, userIdentity);
        }

        @Override
        public String toString() {
            return FederationConstants.WSFED_METHOD + super.toString();
        }
    }
}
