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

package org.apache.cxf.fediz.service.idp.kerberos;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;

import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class KerberosAuthenticationProcessingFilterTest {

    private static final byte[] TICKET = "ticket".getBytes(StandardCharsets.UTF_8);

    private final MockHttpServletRequest request = new MockHttpServletRequest();
    private final MockHttpServletResponse response = new MockHttpServletResponse();
    private final MockFilterChain chain = new MockFilterChain();
    private Authentication received;

    @AfterEach
    public void cleanup() {
        SecurityContextHolder.clearContext();
    }

    @Test
    public void testLoginIsSavedToTheSession() throws Exception {
        // The context of an anonymous user, which might be shared with other requests, is not changed
        SecurityContext before = SecurityContextHolder.getContext();
        request.addHeader("Authorization", "Negotiate " + Base64.getEncoder().encodeToString(TICKET));
        createFilter().doFilter(request, response, chain);

        assertSame(request, chain.getRequest());
        assertArrayEquals(TICKET, ((KerberosServiceRequestToken)received).getToken());
        assertEquals("alice", SecurityContextHolder.getContext().getAuthentication().getName());
        assertNull(before.getAuthentication());

        SecurityContext saved = (SecurityContext)request.getSession()
            .getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        assertNotNull(saved);
        assertEquals("alice", saved.getAuthentication().getName());
    }

    @Test
    public void testRejectedTicket() throws Exception {
        request.addHeader("Authorization", "Negotiate " + Base64.getEncoder().encodeToString(TICKET));
        KerberosAuthenticationProcessingFilter filter = createFilter();
        filter.setAuthenticationManager(authentication -> {
            throw new BadCredentialsException("rejected");
        });
        filter.doFilter(request, response, chain);

        assertEquals(500, response.getStatus());
        assertNull(chain.getRequest());
        assertNotLoggedIn();
    }

    @Test
    public void testInvalidTicket() {
        request.addHeader("Authorization", "Negotiate !");
        assertThrows(IllegalArgumentException.class, () -> createFilter().doFilter(request, response, chain));
        assertNull(received);
        assertNotLoggedIn();
    }

    @Test
    public void testOtherRequests() throws Exception {
        createFilter().doFilter(request, response, chain);
        assertSame(request, chain.getRequest());

        MockFilterChain otherChain = new MockFilterChain();
        request.addHeader("Authorization", "Basic " + Base64.getEncoder().encodeToString(TICKET));
        createFilter().doFilter(request, response, otherChain);
        assertSame(request, otherChain.getRequest());
        assertNull(received);
        assertNotLoggedIn();
    }

    @Test
    public void testAlreadyLoggedIn() throws Exception {
        SecurityContextHolder.getContext().setAuthentication(login("bob"));
        request.addHeader("Authorization", "Negotiate " + Base64.getEncoder().encodeToString(TICKET));
        createFilter().doFilter(request, response, chain);

        assertSame(request, chain.getRequest());
        assertNull(received);
        assertEquals("bob", SecurityContextHolder.getContext().getAuthentication().getName());
    }

    private void assertNotLoggedIn() {
        assertNull(SecurityContextHolder.getContext().getAuthentication());
        assertNull(request.getSession()
                   .getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY));
    }

    private KerberosAuthenticationProcessingFilter createFilter() throws Exception {
        KerberosAuthenticationProcessingFilter filter = new KerberosAuthenticationProcessingFilter();
        filter.setAuthenticationManager(authentication -> {
            received = authentication;
            return login("alice");
        });
        filter.afterPropertiesSet();
        return filter;
    }

    private static Authentication login(String name) {
        return new UsernamePasswordAuthenticationToken(name, "N/A", Collections.emptyList());
    }
}
