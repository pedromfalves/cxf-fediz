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

package org.apache.cxf.fediz.service.idp.beans.samlsso;

import java.io.StringReader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;

import org.w3c.dom.Document;
import org.w3c.dom.Element;

import org.apache.cxf.fediz.core.samlsso.SAMLSSOResponseValidator;
import org.apache.cxf.fediz.core.samlsso.SamlpRequestComponentBuilder;
import org.apache.cxf.fediz.core.util.CertsUtils;
import org.apache.cxf.fediz.core.util.DOMUtils;
import org.apache.cxf.fediz.service.idp.IdpConstants;
import org.apache.cxf.fediz.service.idp.domain.Idp;
import org.apache.cxf.fediz.service.idp.samlsso.SAML2PResponseComponentBuilder;
import org.apache.cxf.fediz.service.idp.samlsso.SAMLAuthnRequest;
import org.apache.cxf.fediz.service.idp.samlsso.SAMLLogoutRequest;
import org.apache.wss4j.common.ext.WSSecurityException;
import org.apache.wss4j.common.saml.OpenSAMLUtil;
import org.apache.wss4j.common.saml.SAMLCallback;
import org.apache.wss4j.common.saml.SAMLKeyInfo;
import org.apache.wss4j.common.saml.SamlAssertionWrapper;
import org.apache.wss4j.common.saml.bean.AuthenticationStatementBean;
import org.apache.wss4j.common.saml.bean.SubjectBean;
import org.apache.wss4j.common.saml.bean.Version;
import org.apache.wss4j.common.saml.builder.SAML2Constants;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.LogoutRequest;
import org.opensaml.saml.saml2.core.LogoutResponse;
import org.opensaml.saml.saml2.core.Response;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.webflow.test.MockExternalContext;
import org.springframework.webflow.test.MockRequestContext;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class SamlResponseCreatorTest {

    private static final String ACS = "https://localhost/fedizhelloworld/secure";

    @BeforeAll
    public static void init() {
        OpenSAMLUtil.initSamlEngine();
    }

    /**
     * The response of the IdP is validated by the code of the plugins
     */
    @Test
    public void testResponse() throws Exception {
        Instant before = Instant.now();
        Response response = createResponse();
        assertTrue(response.getID().startsWith("_"));
        assertEquals("request-1", response.getInResponseTo());
        assertClose(before, response.getIssueInstant());

        SamlAssertionWrapper assertion = new SamlAssertionWrapper(response.getAssertions().get(0).getDOM());
        assertEquals("alice", assertion.getSaml2().getSubject().getNameID().getValue());
        assertClose(before.plusSeconds(300), assertion.getNotOnOrAfter());
        assertClose(before.plusSeconds(300), assertion.getSaml2().getSubject().getSubjectConfirmations().get(0)
                    .getSubjectConfirmationData().getNotOnOrAfter());
        assertion.verifySignature(new SAMLKeyInfo(new java.security.cert.X509Certificate[] {
            CertsUtils.getX509CertificateFromCrypto(CertsUtils.getCryptoFromCertificate("stsKeystoreA.properties"),
                                                    "realma")}));

        assertNotNull(createValidator().validateSamlResponse(response, false));

        SAMLSSOResponseValidator validator = createValidator();
        validator.setSpIdentifier("urn:other");
        assertThrows(WSSecurityException.class, () -> validator.validateSamlResponse(createResponse(), false));
    }

    @Test
    public void testLogoutResponse() throws Exception {
        Instant before = Instant.now();
        String encoded = new SamlResponseCreator().createSAMLLogoutResponse(
            new MockRequestContext(), createIdp(), ACS, "request-1");
        LogoutResponse response = (LogoutResponse)OpenSAMLUtil.fromDom(decode(encoded));
        assertClose(before, response.getIssueInstant());
        assertEquals("request-1", response.getInResponseTo());
        assertEquals(ACS, response.getDestination());
        assertTrue(response.isSigned());
    }

    @Test
    public void testStatusMessage() {
        assertEquals("message", SAML2PResponseComponentBuilder.createStatus("code", "message")
                     .getStatusMessage().getValue());
        assertNull(SAML2PResponseComponentBuilder.createStatus("code", null).getStatusMessage());
    }

    /**
     * ForceAuthn is optional
     */
    @Test
    public void testAuthnRequest() throws Exception {
        assertFalse(new SAMLAuthnRequest(parse("")).isForceAuthn());
        assertFalse(new SAMLAuthnRequest(parse("ForceAuthn='false'")).isForceAuthn());
        assertTrue(new SAMLAuthnRequest(parse("ForceAuthn='true'")).isForceAuthn());
    }

    @Test
    public void testLogoutRequest() {
        LogoutRequest request = SamlpRequestComponentBuilder.createLogoutRequest(
            SamlpRequestComponentBuilder.createIssuer("issuer"), null, null, null);
        assertNull(new SAMLLogoutRequest(request).getNotOnOrAfter());

        Instant notOnOrAfter = Instant.ofEpochSecond(1700000000);
        request.setNotOnOrAfter(notOnOrAfter);
        assertEquals(new Date(1700000000000L), new SAMLLogoutRequest(request).getNotOnOrAfter());
    }

    private static void assertClose(Instant expected, Instant actual) {
        assertTrue(Math.abs(expected.toEpochMilli() - actual.toEpochMilli()) < 20000, expected + " " + actual);
    }

    private static SAMLSSOResponseValidator createValidator() {
        SAMLSSOResponseValidator validator = new SAMLSSOResponseValidator();
        validator.setAssertionConsumerURL(ACS);
        validator.setIssuerIDP("https://localhost/fediz-idp/saml");
        validator.setRequestId("request-1");
        validator.setSpIdentifier("urn:rp");
        validator.setClientAddress("127.0.0.1");
        return validator;
    }

    private static Response createResponse() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("127.0.0.1");
        MockExternalContext externalContext = new MockExternalContext();
        externalContext.setNativeRequest(request);
        MockRequestContext context = new MockRequestContext();
        context.setExternalContext(externalContext);
        context.getFlowScope().put(IdpConstants.SAML_AUTHN_REQUEST, new SAMLAuthnRequest(parse("")));

        String encoded = new SamlResponseCreator().createSAMLResponse(
            context, createIdp(), createToken(), ACS, "request-1", "urn:rp");
        return (Response)OpenSAMLUtil.fromDom(decode(encoded));
    }

    private static Element createToken() throws Exception {
        SAMLCallback callback = new SAMLCallback();
        callback.setSamlVersion(Version.SAML_20);
        callback.setIssuer("sts");
        SubjectBean subject = new SubjectBean("alice", null, SAML2Constants.CONF_BEARER);
        callback.setSubject(subject);
        AuthenticationStatementBean statement = new AuthenticationStatementBean();
        statement.setSubject(subject);
        statement.setAuthenticationMethod("Password");
        callback.setAuthenticationStatementData(Collections.singletonList(statement));

        Document doc = DOMUtils.createDocument();
        Element root = doc.createElement("token");
        doc.appendChild(root);
        root.appendChild(new SamlAssertionWrapper(callback).toDOM(doc));
        return root;
    }

    private static Idp createIdp() throws Exception {
        Idp idp = new Idp();
        idp.setRealm("realm-A");
        idp.setIdpUrl(URI.create("https://localhost/fediz-idp/saml").toURL());
        idp.setCertificate("stsKeystoreA.properties");
        idp.setCertificatePassword("realma");
        return idp;
    }

    private static Element decode(String encoded) throws Exception {
        String xml = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8);
        return DOMUtils.readXml(new StringReader(xml)).getDocumentElement();
    }

    private static AuthnRequest parse(String attributes) throws Exception {
        assertNotNull(XMLObjectProviderRegistrySupport.getParserPool());
        String xml = "<samlp:AuthnRequest xmlns:samlp='urn:oasis:names:tc:SAML:2.0:protocol' ID='_1' Version='2.0' "
            + "IssueInstant='2026-01-01T00:00:00Z' " + attributes + "/>";
        return (AuthnRequest)OpenSAMLUtil.fromDom(DOMUtils.readXml(new StringReader(xml)).getDocumentElement());
    }
}
