package com.cloud.apim.libinjection.test;

import com.cloud.apim.libinjection.LibInjection;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameters;

import java.io.IOException;
import java.util.Collection;

import static org.junit.Assert.assertEquals;

@RunWith(Parameterized.class)
public class XSSFixtureTests {

    private final String testName;
    private final String input;
    private final String expected;

    public XSSFixtureTests(String testName, String input, String expected) {
        this.testName = testName;
        this.input = input;
        this.expected = expected;
    }

    @Parameters(name = "{0}")
    public static Collection<Object[]> data() throws IOException {
        return Fixtures.load("-xss-");
    }

    @Test
    public void testXSS() {
        assertEquals("File: " + testName + "\nInput: " + input,
            expected, String.valueOf(LibInjection.xss(input).code()));
    }
}
