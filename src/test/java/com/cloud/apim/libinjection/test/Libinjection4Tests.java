package com.cloud.apim.libinjection.test;

import com.cloud.apim.libinjection.InjectionResult;
import com.cloud.apim.libinjection.LibInjection;
import com.cloud.apim.libinjection.impl.*;
import org.junit.Test;

import static org.junit.Assert.*;

/**
 * Behaviors of libinjection 4.0.x. All the expected results were checked against
 * the C version 4.0.3.
 */
public class Libinjection4Tests {

    private static void assertXSS(String... inputs) {
        for (String input : inputs) {
            assertEquals(input, InjectionResult.TRUE, LibInjection.xss(input));
        }
    }

    private static void assertNotXSS(String... inputs) {
        for (String input : inputs) {
            assertEquals(input, InjectionResult.FALSE, LibInjection.xss(input));
        }
    }

    private static void assertSQLi(String fingerprint, String input) {
        LibInjectionSQLi.SqliResult result = LibInjectionSQLi.libinjection_sqli(input);
        assertEquals(input, InjectionResult.TRUE, result.result);
        assertEquals(input, fingerprint, result.fingerprint);
    }

    // ---- results (4.0.0)

    @Test
    public void testResult() {
        assertEquals(0, InjectionResult.FALSE.code());
        assertEquals(1, InjectionResult.TRUE.code());
        assertEquals(-1, InjectionResult.ERROR.code());
        assertFalse(InjectionResult.FALSE.isSuspicious());
        assertTrue(InjectionResult.TRUE.isSuspicious());
        assertTrue(InjectionResult.ERROR.isSuspicious());
        assertTrue(new LibInjectionSQLi.SqliResult(InjectionResult.ERROR, "").isSqli);
    }

    @Test
    public void testNullAndEmptyInputs() {
        for (String input : new String[]{null, ""}) {
            assertEquals(InjectionResult.FALSE, LibInjection.xss(input));
            assertEquals(InjectionResult.FALSE, LibInjection.sqli(input));
            assertFalse(LibInjection.isXSS(input));
            assertFalse(LibInjection.isSQLi(input));
        }
    }

    @Test
    public void testParserErrors() {
        assertEquals(InjectionResult.ERROR, LibInjectionHTML5.libinjection_h5_next(null));
        assertEquals(InjectionResult.ERROR, LibInjectionHTML5.libinjection_h5_next(new H5State()));

        H5State hs = new H5State();
        LibInjectionHTML5.libinjection_h5_init(hs, "abc", 3, Html5Flags.DATA_STATE);
        hs.pos = 4;
        assertEquals(InjectionResult.ERROR, LibInjectionHTML5.libinjection_h5_next(hs));
    }

    // ---- XSS

    @Test
    public void testCharactersStrippedFromUrls() {
        // data/xss-updates-2025.txt
        assertXSS(
            "<a href=\"ja&#9;vascript:alert(1)\">x</a>",
            "<a href=\"ja&#x09;vascript:alert(1)\">x</a>",
            "<a href=\"ja&#10;vascript:alert(1)\">x</a>",
            "<a href=\"ja&#13;vascript:alert(1)\">x</a>",
            "<a href=\"ja&Tab;vascript:alert(1)\">x</a>",
            "<a href=\"ja&NewLine;vascript:alert(1)\">x</a>",
            "<a href=\"&Tab;javascript:alert(1)\">x</a>",
            "<form action=\"ja&Tab;vascript:alert(1)\">",
            "<button formaction=\"ja&#9;vascript:alert(1)\">x</button>",
            "<a href=\"vb&#9;script:x\">x</a>",
            "<a href=\"da&#9;ta:text/html,x\">x</a>",
            "<a href=\"ja\tvascript:alert(1)\">x</a>",
            "<a href=\"ja\r\nvascript:alert(1)\">x</a>"
        );
        // not decoded by the browsers either
        assertNotXSS(
            "<a href=\"ja&tab;vascript:alert(1)\">x</a>",
            "<a href=\"ja&Tabvascript:alert(1)\">x</a>",
            "<a href=\"ja&#11;vascript:alert(1)\">x</a>"
        );
    }

    @Test
    public void testReferencesAreNotTruncated() {
        // 330 = 0x14A and 65610 = 0x1004A, 0x4A is 'J'
        assertNotXSS("<a href=\"&#330;avascript:x\">", "<a href=\"&#65610;avascript:x\">", "<a href=\"\u014Aavascript:x\">");
    }

    @Test
    public void testEncodedUrls() {
        assertXSS(
            "<img src=&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;x>",
            "<img src=&#0000106&#0000097&#0000118&#0000097&#0000115&#0000099>",
            "<img src=&#x6A&#x61&#x76&#x61&#x73&#x63>",
            "href=jav&#97",
            "href=ja&#118;a"
        );
    }

    @Test
    public void testNonLatin1References() {
        for (String input : new String[]{"&#x\u20AC", "&#x1\u20AC", "&#\u20AC", "&#1\u20AC", "&\u20AC", "\uD83D\uDE00"}) {
            assertNotXSS("<a href=\"" + input + "\">", "href=" + input);
        }
        assertXSS("<a href=\"\u20ACjavascript:x\">");
    }

    @Test
    public void testTagScanDoesNotStopOn0xFF() {
        // data/xss-github-92.txt
        assertXSS(
            "<input \u00FF onfocus=alert(1) autofocus>",
            "<input x \u00FF onfocus=alert(1) autofocus>",
            "<a href= \u00FF onfocus=alert(1)>"
        );
    }

    @Test
    public void testNullSeparatesAttributes() {
        assertXSS("<a x\0onclick=alert(1)>", "<a onclick\0=alert(1)>");
    }

    // ---- SQLi

    @Test
    public void testLikeAfterAnOperand() {
        assertSQLi("s&(1o", "' OR (8459 LIKE (SELECT 8459)) * 4906 -- ");
    }

    @Test
    public void testCharsetIntroducers() {
        for (String charset : new String[]{"ucs2", "utf8", "utf8mb3", "utf8mb4", "utf16", "utf16le", "utf32", "gb18030", "cp1256"}) {
            assertSQLi("s&sc", "' OR NOT _" + charset + "''#");
        }
    }

    @Test
    public void testControlCharactersAreSkippedBetweenTokens() {
        assertSQLi("s)k1U", "-6342') WHERE 7770=777\b UNION ALL SELECT 7770,7770#");
        for (char c = 0; c <= 32; c++) {
            assertSQLi("1UE1", "1 " + c + "UNION " + c + "SELECT " + c + "1");
        }
        assertSQLi("1UE1", "1 \u007FUNION \u007FSELECT \u007F1");
    }

    @Test
    public void testRightBraceIsFoldedAfterAnyToken() {
        assertSQLi("sos1n", "e'a'!)~}nq'[a]'\\N foo");
        for (String input : new String[]{"%}", "SELECT }", "FROM }", "AND }", "1}"}) {
            SqliState state = new SqliState();
            LibInjectionSQLi.sqli_init(state, input, LibInjectionSQLi.FLAG_QUOTE_NONE | LibInjectionSQLi.FLAG_SQL_ANSI);
            assertEquals(input, 1, LibInjectionSQLi.sqli_fold(state));
        }
    }

    @Test
    public void testKeywordsAreSorted() {
        // they are read with a binary search
        SqliKeywords.Keyword[] keywords = SqliKeywords.SQL_KEYWORDS;
        for (int i = 0; i < keywords.length; i++) {
            assertNotNull("keyword " + i, keywords[i]);
            if (i > 0) {
                assertTrue(keywords[i].word, keywords[i - 1].word.compareTo(keywords[i].word) < 0);
            }
        }
    }
}
