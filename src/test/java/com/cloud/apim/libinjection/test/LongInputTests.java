package com.cloud.apim.libinjection.test;

import com.cloud.apim.libinjection.InjectionResult;
import com.cloud.apim.libinjection.LibInjection;
import com.cloud.apim.libinjection.impl.H5State;
import com.cloud.apim.libinjection.impl.Html5Flags;
import com.cloud.apim.libinjection.impl.LibInjectionHTML5;
import com.cloud.apim.libinjection.impl.LibInjectionSQLi;
import com.cloud.apim.libinjection.impl.SqliState;
import org.junit.Test;

import static org.junit.Assert.*;

public class LongInputTests {

    private static final int LONG = 200000;

    private static String repeat(String unit) {
        StringBuilder sb = new StringBuilder(LONG + unit.length());
        while (sb.length() < LONG) {
            sb.append(unit);
        }
        return sb.toString();
    }

    private static String tokens(String input, Html5Flags flags) {
        H5State hs = new H5State();
        LibInjectionHTML5.libinjection_h5_init(hs, input, input.length(), flags);
        StringBuilder sb = new StringBuilder();
        while (LibInjectionHTML5.libinjection_h5_next(hs) == InjectionResult.TRUE) {
            sb.append(hs.token_type).append(':')
              .append(input, hs.token_start_pos, hs.token_start_pos + hs.token_len).append(' ');
        }
        return sb.toString().trim();
    }

    @Test
    public void testSlashesBetweenAttributes() {
        assertEquals("TAG_NAME_OPEN:a ATTR_NAME:b ATTR_NAME:c TAG_NAME_CLOSE:>", tokens("<a / // b// / c>", Html5Flags.DATA_STATE));
        assertEquals("TAG_NAME_OPEN:a TAG_NAME_SELFCLOSE:/>", tokens("<a // / />", Html5Flags.DATA_STATE));
        assertEquals("TAG_NAME_OPEN:a TAG_NAME_CLOSE:>", tokens("<a // / >", Html5Flags.DATA_STATE));
        assertEquals("ATTR_NAME:b ATTR_VALUE:c TAG_NAME_SELFCLOSE:/>", tokens("//b='c'//>", Html5Flags.VALUE_NO_QUOTE));
        assertEquals("", tokens("/ /", Html5Flags.VALUE_NO_QUOTE));
        assertEquals("", tokens("/", Html5Flags.VALUE_NO_QUOTE));
    }

    @Test
    public void testLongSeparators() {
        for (String slashes : new String[]{repeat("/"), repeat("/ "), repeat("/\0")}) {
            assertFalse(LibInjection.isXSS(slashes));
            assertFalse(LibInjection.isXSS("<a " + slashes));
            assertFalse(LibInjection.isSQLi(slashes));
            // what comes after them is still read
            assertTrue(LibInjection.isXSS("<a " + slashes + "onclick=x>"));
            assertTrue(LibInjection.isXSS("<a b='c'" + slashes + "onclick=x>"));
            assertTrue(LibInjection.isXSS("<a b " + slashes + "onclick=x>"));
            assertTrue(LibInjection.isXSS("<a " + slashes + "><script>"));
        }
    }

    @Test(timeout = 10000)
    public void testLongWordsStartingWithAKeyword() {
        for (String unit : new String[]{"AND.", "OR`", "SELECT.", "IN.", "UNION`", "a.AND."}) {
            String input = repeat(unit);
            LibInjection.isSQLi(input);
            LibInjection.isSQLi("'" + input);
            LibInjection.isSQLi("\"" + input);
        }
        // what comes after a long word is still read
        String word = repeat("z.");
        assertTrue(LibInjection.isSQLi(word + " UNION SELECT 1"));
        assertTrue(LibInjection.isSQLi("1 UNION SELECT " + word + " --"));
        assertTrue(LibInjection.isSQLi(word + "' OR 1=1--"));
    }

    @Test
    public void testWordsAroundTheTokenSize() {
        // a token keeps 31 characters, but the whole word has to be skipped
        for (int len = 1; len < 100; len++) {
            String word = repeat("z").substring(0, len);
            SqliState state = new SqliState();
            LibInjectionSQLi.sqli_init(state, word + " 1", LibInjectionSQLi.FLAG_QUOTE_NONE | LibInjectionSQLi.FLAG_SQL_ANSI);
            assertTrue(LibInjectionSQLi.sqli_tokenize(state));
            assertEquals('n', state.current.type);
            assertEquals(Math.min(len, 31), state.current.len);
            assertTrue(LibInjectionSQLi.sqli_tokenize(state));
            assertEquals('1', state.current.type);
            assertEquals(len + 1, state.current.pos);
        }
    }

    @Test
    public void testLongInputs() {
        String[] starts = {"", "<", "<a ", "<a b=", "<a b='", "</", "<!", "<!--", "<?", "<%", "<![CDATA["};
        for (String start : starts) {
            for (char c = 0; c < 128; c++) {
                String input = start + repeat(String.valueOf(c));
                LibInjection.isXSS(input);
                if (start.isEmpty()) {
                    LibInjection.isSQLi(input);
                }
            }
        }
    }
}
