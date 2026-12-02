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

package org.apache.cxf.fediz.service.idp.protocols;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

import com.sun.net.httpserver.HttpServer;

import org.apache.cxf.fediz.service.idp.IdpConstants;
import org.apache.cxf.fediz.service.idp.domain.Idp;
import org.apache.cxf.fediz.service.idp.domain.TrustedIdp;
import org.apache.cxf.rs.security.jose.jwa.SignatureAlgorithm;
import org.apache.cxf.rs.security.jose.jwk.JsonWebKey;
import org.apache.cxf.rs.security.jose.jwk.JsonWebKeys;
import org.apache.cxf.rs.security.jose.jwk.JwkUtils;
import org.apache.cxf.rs.security.jose.jws.JwsHeaders;
import org.apache.cxf.rs.security.jose.jws.JwsJwtCompactProducer;
import org.apache.cxf.rs.security.jose.jws.JwsUtils;
import org.apache.cxf.rs.security.jose.jws.NoneJwsSignatureProvider;
import org.apache.cxf.rs.security.jose.jwt.JwtClaims;
import org.apache.cxf.ws.security.tokenstore.SecurityToken;
import org.apache.wss4j.common.saml.OpenSAMLUtil;
import org.apache.wss4j.common.saml.SAMLKeyInfo;
import org.apache.wss4j.common.saml.SamlAssertionWrapper;
import org.apache.wss4j.common.saml.builder.SAML2Constants;
import org.springframework.webflow.test.MockRequestContext;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests the login with an OpenId Connect IdP, which is an HTTP server of this test
 */
public class TrustedIdpOIDCProtocolHandlerTest {

    private static HttpServer server;
    private static KeyPair idpKey;
    private static KeyPair otherKey;
    private static String idToken;
    private static String tokenRequest;

    private final Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    private JwtClaims claims;

    @BeforeAll
    public static void init() throws Exception {
        OpenSAMLUtil.initSamlEngine();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        idpKey = generator.generateKeyPair();
        otherKey = generator.generateKeyPair();

        JsonWebKey jwk = JwkUtils.fromRSAPublicKey((RSAPublicKey)idpKey.getPublic(), "RS256");
        jwk.setKeyId("key1");
        // A key which does not tell its algorithm
        JsonWebKey jwkWithoutAlgorithm = JwkUtils.fromRSAPublicKey((RSAPublicKey)idpKey.getPublic(), null);
        jwkWithoutAlgorithm.setKeyId("noalg");
        String jwks = JwkUtils.jwkSetToJson(new JsonWebKeys(Arrays.asList(jwk, jwkWithoutAlgorithm)));

        server = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
        server.createContext("/jwks", exchange -> {
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            send(exchange, jwks);
        });
        server.createContext("/token", exchange -> {
            tokenRequest = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            send(exchange, "{\"access_token\":\"a\",\"token_type\":\"Bearer\",\"id_token\":\"" + idToken + "\"}");
        });
        server.start();
    }

    @AfterAll
    public static void cleanup() {
        server.stop(0);
    }

    @BeforeEach
    public void createClaims() {
        claims = new JwtClaims();
        claims.setIssuer("https://op.example");
        claims.setSubject("subject");
        claims.setAudience("client");
        claims.setIssuedAt(now.getEpochSecond());
        claims.setExpiryTime(now.plusSeconds(200).getEpochSecond());
        claims.setProperty("preferred_username", "alice");
    }

    @Test
    public void testLogin() throws Exception {
        claims.setNotBefore(now.minusSeconds(10).getEpochSecond());
        SecurityToken token = login(idpKey, "key1");

        assertTrue(tokenRequest.contains("grant_type=authorization_code"));
        assertTrue(tokenRequest.contains("code=the-code"));
        assertEquals(now, token.getCreated());
        assertEquals(now.plusSeconds(200), token.getExpires());

        SamlAssertionWrapper assertion = new SamlAssertionWrapper(token.getToken());
        assertEquals("alice", assertion.getSaml2().getSubject().getNameID().getValue());
        assertEquals("realm-A", assertion.getIssuerString());
        assertEquals(SAML2Constants.CONF_BEARER, assertion.getConfirmationMethods().get(0));
        assertEquals(now.minusSeconds(10), assertion.getNotBefore());
        assertEquals(now.plusSeconds(200), assertion.getNotOnOrAfter());
        assertion.verifySignature(new SAMLKeyInfo(new java.security.cert.X509Certificate[] {
            org.apache.cxf.fediz.core.util.CertsUtils.getX509CertificateFromCrypto(
                org.apache.cxf.fediz.core.util.CertsUtils.getCryptoFromCertificate("stsKeystoreA.properties"), "realma")
        }));
    }

    @Test
    public void testWithoutNotBefore() throws Exception {
        SamlAssertionWrapper assertion = new SamlAssertionWrapper(login(idpKey, "key1").getToken());
        Instant notBefore = assertion.getNotBefore();
        assertTrue(!notBefore.isAfter(Instant.now()) && notBefore.isAfter(now.minusSeconds(5)));
    }

    @Test
    public void testSubject() throws Exception {
        claims.removeProperty("preferred_username");
        SamlAssertionWrapper assertion = new SamlAssertionWrapper(login(idpKey, "key1").getToken());
        assertEquals("subject", assertion.getSaml2().getSubject().getNameID().getValue());
    }

    @Test
    public void testOtherKey() {
        assertNull(login(otherKey, "key1"));
    }

    @Test
    public void testUnknownKeyId() {
        // Neither a key in the JSON Web Key Set nor a certificate
        assertNull(login(otherKey, "key2"));
        assertNull(login(idpKey, "key2"));
    }

    @Test
    public void testTamperedToken() {
        String original = sign(idpKey, "key1");
        claims.setProperty("preferred_username", "mallory");
        String[] tampered = sign(idpKey, "key1").split("\\.");
        String[] parts = original.split("\\.");
        assertNull(login(parts[0] + "." + tampered[1] + "." + parts[2]));
    }

    @Test
    public void testUnsignedToken() {
        JwsHeaders headers = new JwsHeaders(SignatureAlgorithm.NONE);
        headers.setKeyId("key1");
        assertNull(login(new JwsJwtCompactProducer(headers, claims).signWith(new NoneJwsSignatureProvider())));
    }

    /**
     * A token which is "signed" with the public key of the IdP, as the secret of a HMAC
     */
    @Test
    public void testHmacWithPublicKey() {
        JwsHeaders headers = new JwsHeaders(SignatureAlgorithm.HS256);
        headers.setKeyId("key1");
        assertNull(login(new JwsJwtCompactProducer(headers, claims).signWith(
            JwsUtils.getHmacSignatureProvider(idpKey.getPublic().getEncoded(), SignatureAlgorithm.HS256))));
    }

    /**
     * Signed with the right key, but not with the configured algorithm
     */
    @Test
    public void testOtherAlgorithm() {
        assertNotNull(login(idpKey, "noalg"));
        for (String kid : new String[] {"key1", "noalg"}) {
            JwsHeaders headers = new JwsHeaders(SignatureAlgorithm.RS512);
            headers.setKeyId(kid);
            assertNull(login(new JwsJwtCompactProducer(headers, claims).signWith(
                JwsUtils.getPrivateKeySignatureProvider(idpKey.getPrivate(), SignatureAlgorithm.RS512))), kid);
        }
    }

    @Test
    public void testOtherAudience() {
        claims.setAudience("other");
        assertThrows(IllegalStateException.class, () -> login(idpKey, "key1"));
    }

    @Test
    public void testExpiredToken() {
        claims.setIssuedAt(now.minusSeconds(200).getEpochSecond());
        claims.setExpiryTime(now.minusSeconds(100).getEpochSecond());
        assertThrows(IllegalStateException.class, () -> login(idpKey, "key1"));
    }

    @Test
    public void testTokenNotYetValid() {
        claims.setNotBefore(now.plusSeconds(100).getEpochSecond());
        assertThrows(IllegalStateException.class, () -> login(idpKey, "key1"));
    }

    @Test
    public void testOldToken() {
        // Issued more than 300 seconds ago
        claims.setIssuedAt(now.minusSeconds(400).getEpochSecond());
        assertThrows(IllegalStateException.class, () -> login(idpKey, "key1"));
    }

    @Test
    public void testMissingClaims() {
        for (String claim : new String[] {"iss", "sub", "aud", "exp", "iat"}) {
            createClaims();
            claims.removeProperty(claim);
            assertThrows(IllegalStateException.class, () -> login(idpKey, "key1"), claim);
        }
    }

    private SecurityToken login(KeyPair key, String kid) {
        return login(sign(key, kid));
    }

    private static SecurityToken login(String token) {
        idToken = token;
        String url = "http://localhost:" + server.getAddress().getPort();

        Map<String, String> parameters = new HashMap<>();
        parameters.put(AbstractTrustedIdpOAuth2ProtocolHandler.CLIENT_ID, "client");
        parameters.put(AbstractTrustedIdpOAuth2ProtocolHandler.CLIENT_SECRET, "secret");
        parameters.put(AbstractTrustedIdpOAuth2ProtocolHandler.TOKEN_ENDPOINT, url + "/token");
        parameters.put(TrustedIdpOIDCProtocolHandler.JWKS_URI, url + "/jwks");
        TrustedIdp trustedIdp = new TrustedIdp();
        trustedIdp.setParameters(parameters);

        Idp idp = new Idp();
        idp.setRealm("realm-A");
        idp.setCertificate("stsKeystoreA.properties");
        idp.setCertificatePassword("realma");

        MockRequestContext context = new MockRequestContext();
        context.getFlowScope().put("code", "the-code");
        context.getFlowScope().put(IdpConstants.HOME_REALM, "realm-B");
        try {
            idp.setIdpUrl(URI.create("https://localhost/fediz-idp/federation").toURL());
        } catch (IOException ex) {
            throw new IllegalArgumentException(ex);
        }
        return new TrustedIdpOIDCProtocolHandler().mapSignInResponse(context, idp, trustedIdp);
    }

    private String sign(KeyPair key, String kid) {
        JwsHeaders headers = new JwsHeaders(SignatureAlgorithm.RS256);
        headers.setKeyId(kid);
        return new JwsJwtCompactProducer(headers, claims)
            .signWith(JwsUtils.getPrivateKeySignatureProvider(key.getPrivate(), SignatureAlgorithm.RS256));
    }

    private static void send(com.sun.net.httpserver.HttpExchange exchange, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(200, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }
}
