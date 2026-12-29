package com.cloud.apim.libinjection.test;

import com.cloud.apim.libinjection.InjectionResult;
import com.cloud.apim.libinjection.impl.LibInjectionSQLi;
import com.cloud.apim.libinjection.impl.LibInjectionXSS;
import org.junit.Test;
import static org.junit.Assert.*;

public class BasicTests {
    
    @Test
    public void testSQLiDetectionWithBasicInjection() {
        String maliciousInput = "1' OR '1'='1";
        assertEquals("Should detect basic SQL injection 1", InjectionResult.TRUE, LibInjectionSQLi.libinjection_is_sqli(maliciousInput));
    }

    @Test
    public void testSQLiDetectionWithBasicInjection2() {
        String maliciousInput = "1234 OR 1=1";
        assertEquals("Should detect basic SQL injection 1", InjectionResult.TRUE, LibInjectionSQLi.libinjection_is_sqli(maliciousInput));
    }

    @Test
    public void testSQLiDetectionWithBasicInjection3() {
        String maliciousInput = "9999 or /* optimizer hint */ true";
        assertEquals("Should detect basic SQL injection 3", InjectionResult.TRUE, LibInjectionSQLi.libinjection_is_sqli(maliciousInput));
    }

    @Test
    public void testSQLiDetectionWithUnionAttack() {
        String maliciousInput = "1 UNION SELECT * FROM users";
        assertEquals("Should detect UNION-based SQL injection", InjectionResult.TRUE, LibInjectionSQLi.libinjection_is_sqli(maliciousInput));
    }

    @Test
    public void testSQLiDetectionWithCleanInput() {
        String cleanInput = "john.doe@example.com";
        assertEquals("Should not detect SQL injection in clean input", InjectionResult.FALSE, LibInjectionSQLi.libinjection_is_sqli(cleanInput));
    }
    
    @Test
    public void testSQLiDetectionWithNullInput() {
        assertEquals("Should return false for null input", InjectionResult.FALSE, LibInjectionSQLi.libinjection_is_sqli(null));
    }
    
    @Test
    public void testSQLiDetectionWithEmptyString() {
        assertEquals("Should return false for empty string", InjectionResult.FALSE, LibInjectionSQLi.libinjection_is_sqli(""));
    }
    
    @Test
    public void testSQLiDetectionWithNumericInput() {
        String numericInput = "12345";
        assertEquals("Should not detect SQL injection in numeric input", InjectionResult.FALSE, LibInjectionSQLi.libinjection_is_sqli(numericInput));
    }
    
    @Test
    public void testXSSDetectionWithScriptTag() {
        String maliciousInput = "<script>alert('XSS')</script>";
        assertEquals("Should detect XSS with script tag", InjectionResult.TRUE, LibInjectionXSS.libinjection_xss(maliciousInput, maliciousInput.length()));
    }
    
    @Test
    public void testXSSDetectionWithImgOnError() {
        String maliciousInput = "<img src=x onerror=alert('XSS')>";
        assertEquals("Should detect XSS with img onerror", InjectionResult.TRUE, LibInjectionXSS.libinjection_xss(maliciousInput, maliciousInput.length()));
    }
    
    @Test
    public void testXSSDetectionWithJavascriptProtocol() {
        String maliciousInput = "<a href='javascript:alert(1)'>click</a>";
        assertEquals("Should detect XSS with javascript: protocol", InjectionResult.TRUE, LibInjectionXSS.libinjection_xss(maliciousInput, maliciousInput.length()));
    }
    
    @Test
    public void testXSSDetectionWithIframe() {
        String maliciousInput = "<iframe src='http://evil.com'></iframe>";
        assertEquals("Should detect XSS with iframe tag", InjectionResult.TRUE, LibInjectionXSS.libinjection_xss(maliciousInput, maliciousInput.length()));
    }
    
    @Test
    public void testXSSDetectionWithCleanHTML() {
        String cleanInput = "<p>Hello World</p>";
        assertEquals("Should not detect XSS in clean HTML", InjectionResult.FALSE, LibInjectionXSS.libinjection_xss(cleanInput, cleanInput.length()));
    }
    
    @Test
    public void testXSSDetectionWithPlainText() {
        String plainText = "This is just plain text";
        assertEquals("Should not detect XSS in plain text", InjectionResult.FALSE, LibInjectionXSS.libinjection_xss(plainText, plainText.length()));
    }
    
    @Test
    public void testXSSDetectionWithEmptyString() {
        String emptyString = "";
        assertEquals("Should not detect XSS in empty string", InjectionResult.FALSE, LibInjectionXSS.libinjection_xss(emptyString, emptyString.length()));
    }
}
