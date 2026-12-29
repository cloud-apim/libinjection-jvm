package com.cloud.apim.libinjection.test;

import com.cloud.apim.libinjection.impl.*;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameters;

import java.io.IOException;
import java.util.Collection;

import static org.junit.Assert.*;

@RunWith(Parameterized.class)
public class SQLiTests {

    private final String testName;
    private final String input;
    private final String expected;

    public SQLiTests(String testName, String input, String expected) {
        this.testName = testName;
        this.input = input;
        this.expected = expected;
    }

    @Parameters(name = "{0}")
    public static Collection<Object[]> data() throws IOException {
        return Fixtures.load("-sqli-");
    }

    @Test
    public void testSQLiFingerprint() {
        String inputValue = input != null ? input : "";
        String expectedValue = expected != null ? expected.trim() : "";

        LibInjectionSQLi.SqliResult result = LibInjectionSQLi.libinjection_sqli(inputValue);

        String actual = result.isSqli ? result.fingerprint : "";
        assertEquals("File: " + testName + "\nInput: " + inputValue, expectedValue, actual.trim());
    }
}
