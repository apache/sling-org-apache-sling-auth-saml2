/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 *
 */

package org.apache.sling.auth.saml2.impl;

import org.apache.sling.api.SlingHttpServletRequest;
import org.apache.sling.api.resource.Resource;
import org.apache.sling.api.resource.ResourceResolverFactory;
import org.apache.sling.auth.saml2.Helpers;
import org.apache.sling.auth.saml2.AuthenticationHandlerSAML2Config;
import org.apache.sling.auth.saml2.SAML2RuntimeException;
import org.apache.sling.auth.saml2.Saml2User;
import org.apache.sling.auth.saml2.Saml2UserMgtService;
import org.apache.sling.auth.saml2.sp.KeyPairCredentials;
import org.apache.sling.auth.saml2.sp.VerifySignatureCredentials;
import org.apache.sling.auth.core.spi.AuthenticationInfo;
import org.apache.jackrabbit.api.security.user.User;
import org.apache.sling.testing.mock.osgi.MockOsgi;
import org.apache.sling.testing.mock.osgi.junit.OsgiContext;
import org.bouncycastle.cert.CertIOException;
import org.bouncycastle.operator.OperatorCreationException;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.mockito.Mockito;
import org.opensaml.core.config.InitializationException;
import org.opensaml.core.xml.XMLObjectBuilder;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Marshaller;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.messaging.context.MessageContext;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.Attribute;
import org.opensaml.saml.saml2.core.AttributeStatement;
import org.opensaml.saml.saml2.core.AttributeValue;
import org.opensaml.saml.saml2.core.Audience;
import org.opensaml.saml.saml2.core.AudienceRestriction;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.Conditions;
import org.opensaml.saml.saml2.core.Issuer;
import org.opensaml.saml.saml2.core.NameIDPolicy;
import org.opensaml.saml.saml2.core.OneTimeUse;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.Subject;
import org.opensaml.saml.saml2.core.SubjectConfirmation;
import org.opensaml.saml.saml2.core.SubjectConfirmationData;
import org.opensaml.saml.saml2.core.Status;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.saml.saml2.encryption.Encrypter;
import org.opensaml.xmlsec.encryption.support.DataEncryptionParameters;
import org.opensaml.xmlsec.encryption.support.KeyEncryptionParameters;
import org.opensaml.xmlsec.encryption.support.EncryptionConstants;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.Signer;
import net.shibboleth.utilities.java.support.xml.SerializeSupport;
import org.opensaml.saml.saml2.metadata.Endpoint;
import org.opensaml.security.credential.Credential;
import org.opensaml.security.x509.BasicX509Credential;
import org.osgi.framework.BundleContext;
import org.osgi.service.component.ComponentContext;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;
import java.lang.reflect.Proxy;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.time.Instant;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Arrays;
import java.util.Dictionary;
import java.util.Hashtable;
import java.util.List;
import java.util.function.Consumer;
import static org.apache.sling.auth.core.spi.AuthenticationHandler.REQUEST_LOGIN_PARAMETER;
import static org.apache.sling.auth.saml2.Activator.initializeOpenSaml;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.Mockito.when;

public class OsgiSamlTest {

    @Rule
    public final OsgiContext osgiContext = new OsgiContext();
    BundleContext bundleContext;
    Saml2UserMgtService userMgtService;
    AuthenticationHandlerSAML2Impl samlHandler;
    AuthenticationHandlerSAML2Impl saml2handlerJKS;
    XMLObjectBuilder<XSString> valueBuilder;
    static KeyStore testKeyStore;

    @BeforeClass
    public static void initializeOpenSAML(){
        try {
            initializeOpenSaml();
            testKeyStore = JKSHelper.createExampleJks();
            JKSHelper.addTestingCertsToKeystore(testKeyStore);
        } catch (InitializationException e) {
            fail(e.getMessage());
        }

    }

    @Before
    public void setup(){
        valueBuilder = XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilderOrThrow(XSString.TYPE_NAME);
        try {
            bundleContext = MockOsgi.newBundleContext();
            ResourceResolverFactory mockFactory = Mockito.mock(ResourceResolverFactory.class);
            osgiContext.registerService(ResourceResolverFactory.class, mockFactory);
            userMgtService = osgiContext.registerService(new Saml2UserMgtServiceImpl());
            samlHandler = osgiContext.registerInjectActivateService(new AuthenticationHandlerSAML2Impl());
            setup_saml2handlerJKS();
        } catch (Exception e){
            fail(e.getMessage());
        }
    }

    @Test
    public void test_default_configs() {
        assertNotNull(samlHandler);
        assertEquals("{}",samlHandler.getSaml2Path());
        assertFalse(samlHandler.getSaml2SPEnabled());
        assertEquals("username",samlHandler.getSaml2userIDAttr());
        assertEquals("http://localhost:8080/",samlHandler.getEntityID());
        assertEquals("http://localhost:8080/sp/consumer",samlHandler.getACSURL());
        assertEquals("/sp/consumer",samlHandler.getAcsPath());
        assertEquals("/home/users/saml",samlHandler.getSaml2userHome());
        assertEquals(null,samlHandler.getSaml2groupMembershipAttr());
        assertTrue(samlHandler.getSyncAttrs().length == 0);
        assertEquals("saml2AuthInfo",samlHandler.getSaml2SessionAttr());
        assertEquals("http://localhost:8080/idp/profile/SAML2/Redirect/SSO", samlHandler.getSaml2IDPDestination());
        assertEquals("https://sling.apache.org/", samlHandler.getSaml2LogoutURL());
        assertFalse(samlHandler.getSaml2SPEncryptAndSign());
        assertEquals(null,samlHandler.getJksFileLocation());
        assertEquals(null,samlHandler.getJksStorePassword());
        assertEquals(null,samlHandler.getIdpCertAlias());
        assertEquals(null,samlHandler.getSpKeysAlias());
        assertEquals(null,samlHandler.getSpKeysPassword());
    }

    @Test
    public void test_not_ignored_when_saml2_specified(){
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        when(request.getParameter(REQUEST_LOGIN_PARAMETER)).thenReturn("SAML2");
        assertFalse(samlHandler.ignoreRequestCredentials(request));
    }

    @Test
    public void test_disabled_saml_handler(){
        assertFalse(samlHandler.getSaml2SPEnabled());
        final HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        final HttpServletResponse response = Mockito.mock(HttpServletResponse.class);
        assertNull(samlHandler.extractCredentials(request,response));
        try{
            assertFalse(samlHandler.requestCredentials(request,response));
        } catch (IOException e){
            fail(e.getMessage());
        }
    }

    @Test
    public void test_doUserManagement(){
        // returns null
        assertNull(samlHandler.doUserManagement(null));
        Assertion assertion1 = Helpers.buildSAMLObject(Assertion.class);
        assertNull(samlHandler.doUserManagement(assertion1));
        Assertion assertion2 = Helpers.buildSAMLObject(Assertion.class);
        assertion2.getAttributeStatements().add(Helpers.buildSAMLObject(AttributeStatement.class));
        assertNull(samlHandler.doUserManagement(assertion2));

        // returns null
        Assertion assertion3 = Helpers.buildSAMLObject(Assertion.class);
        assertion3.setIssueInstant(Instant.ofEpochMilli(0));
        assertion3.setVersion(SAMLVersion.VERSION_20);
        assertion3.setID("ASSERTION_3");
        AttributeStatement anyAttrStmt = Helpers.buildSAMLObject(AttributeStatement.class);
        Attribute anyAttribute = Helpers.buildSAMLObject(Attribute.class);
        anyAttribute.setName("anyKey");
        final XSString value = valueBuilder.buildObject(AttributeValue.DEFAULT_ELEMENT_NAME, XSString.TYPE_NAME);
        value.setValue("bar");
        anyAttribute.getAttributeValues().add(value);
        anyAttrStmt.getAttributes().add(anyAttribute);
        assertion3.getAttributeStatements().add(anyAttrStmt);
    }

    @Test
    public void test_authn_request(){
        Instant before = Instant.now();
        AuthnRequest authnRequest = samlHandler.buildAuthnRequest();
        Instant after = Instant.now();
        assertNotNull(authnRequest);
        assertEquals(samlHandler.getSaml2IDPDestination(), authnRequest.getDestination());
        assertFalse(authnRequest.getIssueInstant().isBefore(before));
        assertFalse(authnRequest.getIssueInstant().isAfter(after));
        assertEquals(SAMLConstants.SAML2_POST_BINDING_URI, authnRequest.getProtocolBinding());
        assertEquals(samlHandler.getACSURL(), authnRequest.getAssertionConsumerServiceURL());
        assertTrue(authnRequest.getID().length()==33);
    }

    @Test
    public void test_decodeHttpPostSamlResp(){
        SlingHttpServletRequest request = Mockito.mock(SlingHttpServletRequest.class);
        when(request.getMethod()).thenReturn("POST");
        // <?xml version="1.0" encoding="UTF-8"?>
        // <samlp:Response ID="foo" IssueInstant="1970-01-01T00:00:00.000Z" Version="2.0"
        //   xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
        //   <samlp:Status>
        //      <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
        //   </samlp:Status>
        // </samlp:Response>
        when(request.getParameter("SAMLResponse")).thenReturn("PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4KPHNhbWxwOlJlc3Bvbn"
            + "NlIElEPSJmb28iIElzc3VlSW5zdGFudD0iMTk3MC0wMS0wMVQwMDowMDowMC4wMDBaIiBWZXJzaW9uPSIyLjAiIHhtbG5zOnN"
            + "hbWxwPSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6cHJvdG9jb2wiPjxzYW1scDpTdGF0dXM+PHNhbWxwOlN0YXR1c0Nv"
            + "ZGUgVmFsdWU9InVybjpvYXNpczpuYW1lczp0YzpTQU1MOjIuMDpzdGF0dXM6U3VjY2VzcyIvPjwvc2FtbHA6U3RhdHVzPjwvc"
            + "2FtbHA6UmVzcG9uc2U+");
        MessageContext messageContext = samlHandler.decodeHttpPostSamlResp(request);
        assertTrue(messageContext.getMessage() instanceof Response);
        Response response = (Response) messageContext.getMessage();
        assertEquals("urn:oasis:names:tc:SAML:2.0:status:Success", response.getStatus().getStatusCode().getValue());
        assertEquals("foo", response.getID());
        assertEquals("urn:oasis:names:tc:SAML:2.0:protocol", response.getElementQName().getNamespaceURI());
    }

    @Test
    public void test_buildIssuer(){
        Issuer issuer = samlHandler.buildIssuer();
        assertEquals(samlHandler.getEntityID(), issuer.getValue());
    }

    @Test
    public void test_buildNameIdPolicy(){
        NameIDPolicy nameIDPolicy = samlHandler.buildNameIdPolicy();
        assertTrue(nameIDPolicy.getAllowCreate());
        assertEquals("urn:oasis:names:tc:SAML:2.0:nameid-format:transient", nameIDPolicy.getFormat());
    }

    @Test
    public void test_getIPDEndpoint(){
        Endpoint endpoint = samlHandler.getIPDEndpoint();
        assertEquals("http://localhost:8080/idp/profile/SAML2/Redirect/SSO", endpoint.getLocation());
        assertEquals("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",endpoint.getBinding());
    }

    @Test
    public void test_getSLOEndpoint(){
        Endpoint endpoint = samlHandler.getSLOEndpoint();
        assertEquals("https://sling.apache.org/", endpoint.getLocation());
        assertEquals("urn:oasis:names:tc:SAML:2.0:bindings:PAOS",endpoint.getBinding());
    }

    @Test
    public void test_saml2user(){
        Saml2User samlUser = new Saml2User("test-user");
        Saml2User samlUser2 = new Saml2User();
        samlUser2.setId("test-user");
        assertTrue(samlUser.getId().equals(samlUser2.getId()));
        samlUser.addGroupMembership("test-group");
        XSString xmlObject = Mockito.mock(XSString.class);
        when(xmlObject.getValue()).thenReturn("212-555-1234");
        samlUser.addUserProperty("phone", xmlObject);
        assertEquals("212-555-1234",samlUser.getUserProperties().get("phone"));
        assertEquals("test-user", samlUser.getId());
        assertTrue( samlUser.getGroupMembership().contains("test-group"));
    }

    @Test (expected = IllegalArgumentException.class)
    public void test_buildSAMLObjectNoSuchFieldException(){
        Helpers.buildSAMLObject(Resource.class);
    }

    @Test
    public void test_withJKS() throws NoSuchAlgorithmException, CertificateException, CertIOException, OperatorCreationException, KeyStoreException {
        assertEquals("./target/exampleSaml2.jks", saml2handlerJKS.getJksFileLocation());
        assertEquals("password", saml2handlerJKS.getJksStorePassword());
        assertTrue(saml2handlerJKS.getSaml2SPEncryptAndSign());
        assertTrue(saml2handlerJKS.getSaml2SPEnabled());
    }

    @Test
    public void test_JKS_sp_KeyPair() {
        BasicX509Credential spX509Cred = KeyPairCredentials
            .getCredential( saml2handlerJKS.getJksFileLocation(),
                saml2handlerJKS.getJksStorePassword().toCharArray(),
                saml2handlerJKS.getSpKeysAlias(),
                saml2handlerJKS.getSpKeysPassword().toCharArray()
            );
        Credential idpCert = VerifySignatureCredentials.getCredential(saml2handlerJKS.getJksFileLocation(),
                saml2handlerJKS.getJksStorePassword().toCharArray(),
                saml2handlerJKS.getIdpCertAlias());
        assertEquals(saml2handlerJKS.getIdpVerificationCert().getPublicKey().toString(), idpCert.getPublicKey().toString());
        assertEquals(saml2handlerJKS.getSpKeypair().getPublicKey().toString(), spX509Cred.getPublicKey().toString());
    }

    @Test (expected = SAML2RuntimeException.class)
    public void test_JKS_bad_sp_KeyPair() {
        BasicX509Credential spX509Cred = KeyPairCredentials
            .getCredential( saml2handlerJKS.getJksFileLocation(),
                    saml2handlerJKS.getJksStorePassword().toCharArray(),
                    saml2handlerJKS.getSpKeysAlias(),
                    "bad password".toCharArray()
                );
    }

    @Test (expected = SAML2RuntimeException.class)
    public void test_JKS_bad_idp_cert() {
        Credential idpX509Cred = VerifySignatureCredentials
            .getCredential( saml2handlerJKS.getJksFileLocation(),
                    "bad password".toCharArray(),
                    saml2handlerJKS.getIdpCertAlias()
            );
    }

    @Test
    public void test_signature_required_with_and_without_encryption() throws Exception {
        for (boolean encrypted : new boolean[]{false, true}) {
            AuthenticationHandlerSAML2Impl handler = loginHandler(encrypted);
            HttpServletRequest request = loginRequest(handler, samlResponse(handler, null, false));
            assertEquals(AuthenticationInfo.FAIL_AUTH, handler.extractCredentials(request, Mockito.mock(HttpServletResponse.class)));
            Mockito.verify(handler, Mockito.never()).doUserManagement(Mockito.any(Assertion.class));
        }
    }

    @Test
    public void test_wrong_signing_key_rejected_with_and_without_encryption() throws Exception {
        for (boolean encrypted : new boolean[]{false, true}) {
            AuthenticationHandlerSAML2Impl handler = loginHandler(encrypted);
            HttpServletRequest request = loginRequest(handler, samlResponse(handler, saml2handlerJKS.getSpKeypair(), false));
            assertEquals(AuthenticationInfo.FAIL_AUTH, handler.extractCredentials(request, Mockito.mock(HttpServletResponse.class)));
            Mockito.verify(handler, Mockito.never()).doUserManagement(Mockito.any(Assertion.class));
        }
    }

    @Test
    public void test_tampered_signature_rejected_with_and_without_encryption() throws Exception {
        Credential signingKey = idpSigningKey();
        for (boolean encrypted : new boolean[]{false, true}) {
            AuthenticationHandlerSAML2Impl handler = loginHandler(encrypted);
            HttpServletRequest request = loginRequest(handler, samlResponse(handler, signingKey, true));
            assertEquals(AuthenticationInfo.FAIL_AUTH, handler.extractCredentials(request, Mockito.mock(HttpServletResponse.class)));
            Mockito.verify(handler, Mockito.never()).doUserManagement(Mockito.any(Assertion.class));
        }
    }

    @Test
    public void test_signed_assertion_accepted_with_and_without_encryption() throws Exception {
        Credential signingKey = idpSigningKey();
        for (boolean encrypted : new boolean[]{false, true}) {
            AuthenticationHandlerSAML2Impl handler = loginHandler(encrypted);
            HttpServletRequest request = loginRequest(handler, samlResponse(handler, signingKey, false));
            AuthenticationInfo info = handler.extractCredentials(request, Mockito.mock(HttpServletResponse.class));
            assertNotNull(info);
            assertEquals("test-user", info.getUser());
            Mockito.verify(handler).doUserManagement(Mockito.any(Assertion.class));
        }
    }

    @Test
    public void test_invalid_signed_assertion_conditions_rejected() throws Exception {
        List<Consumer<Assertion>> invalidAssertions = Arrays.asList(
                assertion -> assertion.setIssuer(null),
                assertion -> assertion.getIssuer().setValue(""),
                assertion -> assertion.getIssuer().setValue("https://other-idp.invalid"),
                assertion -> assertion.setConditions(null),
                assertion -> assertion.getConditions().setNotBefore(Instant.now().plusSeconds(60)),
                assertion -> assertion.getConditions().setNotOnOrAfter(Instant.now()),
                assertion -> assertion.getConditions().setNotOnOrAfter(null),
                assertion -> assertion.getConditions().getAudienceRestrictions().clear(),
                assertion -> assertion.getConditions().getAudienceRestrictions().get(0).getAudiences().clear(),
                assertion -> assertion.getConditions().getAudienceRestrictions().get(0).getAudiences().get(0)
                        .setURI("https://other-sp.invalid"),
                assertion -> assertion.getConditions().getAudienceRestrictions().add(audienceRestriction("other-sp")),
                assertion -> assertion.getConditions().getConditions().add(Helpers.buildSAMLObject(OneTimeUse.class)),
                assertion -> assertion.setSubject(null),
                assertion -> assertion.getSubject().getSubjectConfirmations().clear(),
                assertion -> assertion.getSubject().getSubjectConfirmations().get(0).setMethod("other-method"),
                assertion -> assertion.getSubject().getSubjectConfirmations().get(0).setSubjectConfirmationData(null),
                assertion -> confirmationData(assertion).setNotBefore(Instant.now().plusSeconds(60)),
                assertion -> confirmationData(assertion).setNotBefore(Instant.now().minusSeconds(60)),
                assertion -> confirmationData(assertion).setNotOnOrAfter(Instant.now()),
                assertion -> confirmationData(assertion).setNotOnOrAfter(null),
                assertion -> confirmationData(assertion).setRecipient("https://other-sp.invalid/acs"),
                assertion -> confirmationData(assertion).setRecipient(null),
                assertion -> confirmationData(assertion).setInResponseTo("_other-request"),
                assertion -> confirmationData(assertion).setInResponseTo(null));
        Credential signingKey = idpSigningKey();
        for (boolean encrypted : new boolean[]{false, true}) {
            AuthenticationHandlerSAML2Impl handler = loginHandler(encrypted);
            for (int i = 0; i < invalidAssertions.size(); i++) {
                Response response = samlResponse(handler, signingKey, false, invalidAssertions.get(i));
                assertEquals("Invalid assertion case " + i + ", encrypted=" + encrypted,
                        AuthenticationInfo.FAIL_AUTH, handler.extractCredentials(
                                loginRequest(handler, response), Mockito.mock(HttpServletResponse.class)));
                Mockito.verify(handler, Mockito.never()).doUserManagement(Mockito.any(Assertion.class));
            }
        }
    }

    @Test
    public void test_invalid_response_binding_and_status_rejected() throws Exception {
        List<Consumer<Response>> invalidResponses = Arrays.asList(
                response -> response.setIssuer(null),
                response -> response.getIssuer().setValue(""),
                response -> response.getIssuer().setValue("https://other-idp.invalid"),
                response -> response.setDestination(null),
                response -> response.setDestination("https://other-sp.invalid/acs"),
                response -> response.setInResponseTo(null),
                response -> response.setInResponseTo("_other-request"),
                response -> response.setStatus(null),
                response -> response.getStatus().setStatusCode(null),
                response -> response.getStatus().getStatusCode().setValue(StatusCode.RESPONDER));
        Credential signingKey = idpSigningKey();
        for (boolean encrypted : new boolean[]{false, true}) {
            AuthenticationHandlerSAML2Impl handler = loginHandler(encrypted);
            for (Consumer<Response> invalidResponse : invalidResponses) {
                Response response = samlResponse(handler, signingKey, false);
                invalidResponse.accept(response);
                assertEquals(AuthenticationInfo.FAIL_AUTH, handler.extractCredentials(
                        loginRequest(handler, response), Mockito.mock(HttpServletResponse.class)));
                Mockito.verify(handler, Mockito.never()).doUserManagement(Mockito.any(Assertion.class));
            }
            HttpServletRequest request = loginRequest(handler, samlResponse(handler, signingKey, false));
            when(request.getSession().getAttribute(AbstractSamlHandler.SAML2_REQUEST_ID)).thenReturn(null);
            assertEquals(AuthenticationInfo.FAIL_AUTH, handler.extractCredentials(
                    request, Mockito.mock(HttpServletResponse.class)));
            Mockito.verify(handler, Mockito.never()).doUserManagement(Mockito.any(Assertion.class));
        }
    }

    @Test
    public void test_valid_audience_alternatives_and_bearer_confirmation_accepted() throws Exception {
        Credential signingKey = idpSigningKey();
        for (boolean encrypted : new boolean[]{false, true}) {
            AuthenticationHandlerSAML2Impl handler = loginHandler(encrypted);
            Response response = samlResponse(handler, signingKey, false, assertion -> {
                assertion.getConditions().setNotBefore(null);
                Audience alternative = Helpers.buildSAMLObject(Audience.class);
                alternative.setURI("https://other-sp.invalid");
                assertion.getConditions().getAudienceRestrictions().get(0).getAudiences().add(alternative);
                assertion.getConditions().getAudienceRestrictions().add(audienceRestriction(handler.getEntityID()));
                SubjectConfirmation invalid = Helpers.buildSAMLObject(SubjectConfirmation.class);
                invalid.setMethod(SubjectConfirmation.METHOD_BEARER);
                assertion.getSubject().getSubjectConfirmations().add(0, invalid);
            });
            AuthenticationInfo info = handler.extractCredentials(
                    loginRequest(handler, response), Mockito.mock(HttpServletResponse.class));
            assertNotNull(info);
            assertEquals("test-user", info.getUser());
            Mockito.verify(handler).doUserManagement(Mockito.any(Assertion.class));
        }
    }

    @Test
    public void test_rejected_user_is_not_synchronized_or_authenticated() throws Exception {
        AuthenticationHandlerSAML2Impl handler = loginHandler(false);
        Mockito.doReturn(null).when(handler).doUserManagement(Mockito.any(Assertion.class));
        assertEquals(AuthenticationInfo.FAIL_AUTH, handler.extractCredentials(
                loginRequest(handler, samlResponse(handler, idpSigningKey(), false)),
                Mockito.mock(HttpServletResponse.class)));

        Saml2UserMgtService service = Mockito.mock(Saml2UserMgtService.class);
        when(service.setUp()).thenReturn(true);
        Dictionary<String, Object> props = new Hashtable<>();
        props.put("saml2userIDAttr", "username");
        osgiContext.registerService(Saml2UserMgtService.class, service,
                java.util.Collections.singletonMap("service.ranking", Integer.MAX_VALUE));
        AuthenticationHandlerSAML2Impl realHandler = osgiContext.registerInjectActivateService(
                new AuthenticationHandlerSAML2Impl(), props);
        Assertion assertion = Helpers.buildSAMLObject(Assertion.class);
        AttributeStatement statement = Helpers.buildSAMLObject(AttributeStatement.class);
        Attribute username = Helpers.buildSAMLObject(Attribute.class);
        username.setName("username");
        XSString value = valueBuilder.buildObject(AttributeValue.DEFAULT_ELEMENT_NAME, XSString.TYPE_NAME);
        value.setValue("admin");
        username.getAttributeValues().add(value);
        statement.getAttributes().add(username);
        assertion.getAttributeStatements().add(statement);
        assertNull(realHandler.doUserManagement(assertion));
        Mockito.verify(service).getOrCreateSamlUser(Mockito.any(Saml2User.class), Mockito.eq("/home/users/saml"));
        Mockito.verify(service, Mockito.never()).updateGroupMembership(Mockito.any(Saml2User.class));
        Mockito.verify(service, Mockito.never()).updateUserProperties(Mockito.any(Saml2User.class));
        Mockito.verify(service).cleanUp();
    }

    @Test
    public void test_missing_multiple_or_unexpected_assertion_forms_rejected() throws Exception {
        Credential signingKey = idpSigningKey();
        for (boolean encrypted : new boolean[]{false, true}) {
            AuthenticationHandlerSAML2Impl handler = loginHandler(encrypted);
            Response empty = Helpers.buildSAMLObject(Response.class);
            assertEquals(AuthenticationInfo.FAIL_AUTH, handler.extractCredentials(
                    loginRequest(handler, empty), Mockito.mock(HttpServletResponse.class)));
            Mockito.verify(handler, Mockito.never()).doUserManagement(Mockito.any(Assertion.class));
            Response multiple = samlResponse(handler, signingKey, false);
            if (encrypted) {
                multiple.getEncryptedAssertions().add(XMLObjectSupport.cloneXMLObject(multiple.getEncryptedAssertions().get(0)));
            } else {
                multiple.getAssertions().add(XMLObjectSupport.cloneXMLObject(multiple.getAssertions().get(0)));
            }
            assertEquals(AuthenticationInfo.FAIL_AUTH, handler.extractCredentials(
                    loginRequest(handler, multiple), Mockito.mock(HttpServletResponse.class)));
            Mockito.verify(handler, Mockito.never()).doUserManagement(Mockito.any(Assertion.class));

            Response wrongForm = samlResponse(loginHandler(!encrypted), signingKey, false);
            assertEquals(AuthenticationInfo.FAIL_AUTH, handler.extractCredentials(
                    loginRequest(handler, wrongForm), Mockito.mock(HttpServletResponse.class)));
            Mockito.verify(handler, Mockito.never()).doUserManagement(Mockito.any(Assertion.class));

            Response mixed = samlResponse(handler, signingKey, false);
            if (encrypted) {
                mixed.getAssertions().add(XMLObjectSupport.cloneXMLObject(wrongForm.getAssertions().get(0)));
            } else {
                mixed.getEncryptedAssertions().add(
                        XMLObjectSupport.cloneXMLObject(wrongForm.getEncryptedAssertions().get(0)));
            }
            assertEquals(AuthenticationInfo.FAIL_AUTH, handler.extractCredentials(
                    loginRequest(handler, mixed), Mockito.mock(HttpServletResponse.class)));
            Mockito.verify(handler, Mockito.never()).doUserManagement(Mockito.any(Assertion.class));
        }
    }

    @Test(expected = IllegalStateException.class)
    public void test_enabled_handler_requires_verification_certificate() throws Exception {
        AuthenticationHandlerSAML2Config config = (AuthenticationHandlerSAML2Config) Proxy.newProxyInstance(
                AuthenticationHandlerSAML2Config.class.getClassLoader(),
                new Class<?>[]{AuthenticationHandlerSAML2Config.class},
                (proxy, method, args) -> method.getName().equals("saml2SPEnabled") ? true : method.getDefaultValue());
        ComponentContext context = Mockito.mock(ComponentContext.class);
        when(context.getBundleContext()).thenReturn(osgiContext.bundleContext());
        new AuthenticationHandlerSAML2Impl().activate(config, context);
    }

    @Test
    public void test_enabled_handler_requires_idp_entity_id() throws Exception {
        for (boolean encrypted : new boolean[]{false, true}) {
            for (String issuer : new String[]{null, "", "  "}) {
                AuthenticationHandlerSAML2Config config = (AuthenticationHandlerSAML2Config) Proxy.newProxyInstance(
                        AuthenticationHandlerSAML2Config.class.getClassLoader(),
                        new Class<?>[]{AuthenticationHandlerSAML2Config.class},
                        (proxy, method, args) -> {
                            switch (method.getName()) {
                                case "saml2SPEnabled": return true;
                                case "saml2SPEncryptAndSign": return encrypted;
                                case "saml2IDPEntityID": return issuer;
                                case "jksFileLocation": return JKSHelper.KEYSTORE_TEST_PATH;
                                case "idpCertAlias": return JKSHelper.IDP_ALIAS;
                                default: return method.getDefaultValue();
                            }
                        });
                ComponentContext context = Mockito.mock(ComponentContext.class);
                when(context.getBundleContext()).thenReturn(osgiContext.bundleContext());
                try {
                    new AuthenticationHandlerSAML2Impl().activate(config, context);
                    fail("An enabled handler must require an IdP entity ID");
                } catch (IllegalStateException e) {
                    assertTrue(e.getMessage().contains("IdP entity ID"));
                }
            }
        }
    }

    @Test(expected = SAML2RuntimeException.class)
    public void test_missing_idp_certificate_rejected() {
        VerifySignatureCredentials.getCredential(JKSHelper.KEYSTORE_TEST_PATH,
                JKSHelper.KEYSTORE_TEST_PASSWORD, "missing");
    }

    private Credential idpSigningKey() {
        return KeyPairCredentials.getCredential(JKSHelper.KEYSTORE_TEST_PATH,
                JKSHelper.KEYSTORE_TEST_PASSWORD, JKSHelper.IDP_ALIAS + "key", JKSHelper.KEYSTORE_TEST_PASSWORD);
    }

    private AuthenticationHandlerSAML2Impl loginHandler(boolean encrypted) throws Exception {
        Dictionary<String, Object> props = new Hashtable<>();
        props.put("saml2SPEnabled", true);
        props.put("saml2IDPEntityID", "https://idp.example.test");
        props.put("saml2SPEncryptAndSign", encrypted);
        props.put("jksFileLocation", JKSHelper.KEYSTORE_TEST_PATH);
        props.put("jksStorePassword", new String(JKSHelper.KEYSTORE_TEST_PASSWORD));
        props.put("idpCertAlias", JKSHelper.IDP_ALIAS);
        if (encrypted) {
            props.put("spKeysAlias", JKSHelper.SP_ALIAS);
            props.put("spKeysPassword", new String(JKSHelper.SP_TEST_PASSWORD));
        }
        AuthenticationHandlerSAML2Impl handler = Mockito.spy(new AuthenticationHandlerSAML2Impl());
        osgiContext.registerInjectActivateService(handler, props);
        Mockito.doNothing().when(handler).doClassloading();
        User user = Mockito.mock(User.class);
        when(user.getID()).thenReturn("test-user");
        Mockito.doReturn(user).when(handler).doUserManagement(Mockito.any(Assertion.class));
        return handler;
    }

    private HttpServletRequest loginRequest(AuthenticationHandlerSAML2Impl handler, Response response) throws Exception {
        String sessionAttribute = handler.getSaml2SessionAttr();
        String acsPath = handler.getAcsPath();
        Marshaller marshaller = XMLObjectProviderRegistrySupport.getMarshallerFactory().getMarshaller(response);
        String xml = SerializeSupport.nodeToString(marshaller.marshall(response));
        HttpSession session = Mockito.mock(HttpSession.class);
        when(session.getAttribute(sessionAttribute)).thenReturn("relay-state");
        when(session.getAttribute(AbstractSamlHandler.SAML2_REQUEST_ID)).thenReturn("_request");
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        when(request.getSession(false)).thenReturn(session);
        when(request.getSession()).thenReturn(session);
        when(request.getRequestURI()).thenReturn(acsPath);
        when(request.getMethod()).thenReturn("POST");
        when(request.getParameter("RelayState")).thenReturn("relay-state");
        when(request.getParameter("SAMLResponse")).thenReturn(
                Base64.getEncoder().encodeToString(xml.getBytes(StandardCharsets.UTF_8)));
        return request;
    }

    private Response samlResponse(AuthenticationHandlerSAML2Impl handler, Credential signingKey, boolean tampered)
            throws Exception {
        return samlResponse(handler, signingKey, tampered, assertion -> {});
    }

    private Response samlResponse(AuthenticationHandlerSAML2Impl handler, Credential signingKey, boolean tampered,
            Consumer<Assertion> customize) throws Exception {
        Assertion assertion = Helpers.buildSAMLObject(Assertion.class);
        assertion.setID("_assertion");
        assertion.setIssueInstant(Instant.now());
        assertion.setIssuer(idpIssuer());
        Subject subject = Helpers.buildSAMLObject(Subject.class);
        SubjectConfirmation confirmation = Helpers.buildSAMLObject(SubjectConfirmation.class);
        confirmation.setMethod(SubjectConfirmation.METHOD_BEARER);
        SubjectConfirmationData data = Helpers.buildSAMLObject(SubjectConfirmationData.class);
        data.setInResponseTo("_request");
        data.setRecipient(handler.getACSURL());
        data.setNotOnOrAfter(Instant.now().plusSeconds(120));
        confirmation.setSubjectConfirmationData(data);
        subject.getSubjectConfirmations().add(confirmation);
        assertion.setSubject(subject);
        Conditions conditions = Helpers.buildSAMLObject(Conditions.class);
        conditions.setNotBefore(Instant.now().minusSeconds(60));
        conditions.setNotOnOrAfter(Instant.now().plusSeconds(120));
        conditions.getAudienceRestrictions().add(audienceRestriction(handler.getEntityID()));
        assertion.setConditions(conditions);
        customize.accept(assertion);
        if (signingKey != null) {
            Signature signature = Helpers.buildSAMLObject(Signature.class);
            signature.setSigningCredential(signingKey);
            signature.setSignatureAlgorithm(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256);
            signature.setCanonicalizationAlgorithm(SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
            assertion.setSignature(signature);
            XMLObjectSupport.marshall(assertion);
            Signer.signObject(signature);
            if (tampered) {
                assertion.getDOM().setAttribute("IssueInstant", Instant.now().minusSeconds(10).toString());
            }
        }
        Response response = Helpers.buildSAMLObject(Response.class);
        response.setID("_response");
        response.setIssueInstant(Instant.now());
        response.setIssuer(idpIssuer());
        response.setDestination(handler.getACSURL());
        response.setInResponseTo("_request");
        Status status = Helpers.buildSAMLObject(Status.class);
        StatusCode code = Helpers.buildSAMLObject(StatusCode.class);
        code.setValue(StatusCode.SUCCESS);
        status.setStatusCode(code);
        response.setStatus(status);
        if (handler.getSaml2SPEncryptAndSign()) {
            DataEncryptionParameters encryption = new DataEncryptionParameters();
            encryption.setAlgorithm(EncryptionConstants.ALGO_ID_BLOCKCIPHER_AES256);
            KeyEncryptionParameters keyEncryption = new KeyEncryptionParameters();
            keyEncryption.setEncryptionCredential(handler.getSpKeypair());
            keyEncryption.setAlgorithm(EncryptionConstants.ALGO_ID_KEYTRANSPORT_RSAOAEP);
            Encrypter encrypter = new Encrypter(encryption, keyEncryption);
            encrypter.setKeyPlacement(Encrypter.KeyPlacement.INLINE);
            response.getEncryptedAssertions().add(encrypter.encrypt(assertion));
        } else {
            response.getAssertions().add(assertion);
        }
        return response;
    }

    private AudienceRestriction audienceRestriction(String entityID) {
        AudienceRestriction restriction = Helpers.buildSAMLObject(AudienceRestriction.class);
        Audience audience = Helpers.buildSAMLObject(Audience.class);
        audience.setURI(entityID);
        restriction.getAudiences().add(audience);
        return restriction;
    }

    private Issuer idpIssuer() {
        Issuer issuer = Helpers.buildSAMLObject(Issuer.class);
        issuer.setValue("https://idp.example.test");
        return issuer;
    }

    private SubjectConfirmationData confirmationData(Assertion assertion) {
        return assertion.getSubject().getSubjectConfirmations().get(0).getSubjectConfirmationData();
    }


    void setup_saml2handlerJKS(){
        Dictionary<String, Object> props = new Hashtable<>();
        props.put("jksFileLocation","./target/exampleSaml2.jks");
        props.put("saml2SPEnabled",true);
        props.put("saml2IDPEntityID", "https://idp.example.test");
        props.put("saml2SPEncryptAndSign",true);
        props.put("jksStorePassword","password");
        props.put("idpCertAlias","idpCertAlias");
        props.put("spKeysAlias","spAlias");
        props.put("spKeysPassword","sppassword");
        try {
            saml2handlerJKS = osgiContext.registerInjectActivateService(new AuthenticationHandlerSAML2Impl(), props);
        } catch (Exception e) {
            e.printStackTrace();
            fail(e.getMessage());
        }
    }
}
