import unittest

from tests.helpers import CaseTest, ssh, web


class RuleTests(CaseTest):
    def test_guessing_then_login(self):
        self.write("auth.log", "".join(ssh(f"09:00:0{i}", "Failed") for i in range(5))
                   + ssh("09:01:00", "Accepted"))
        self.assertEqual(self.titles(self.build()),
                         ["Login from 203.0.113.7 after password guessing",
                          "Password guessing from 203.0.113.7"])

    def test_slow_failures_and_one_typing_mistake_are_ignored(self):
        self.write("auth.log", "".join(ssh(f"1{i}:00:00", "Failed") for i in range(6))
                   + ssh("17:00:00", "Failed", "192.0.2.9") + ssh("17:00:05", "Accepted", "192.0.2.9"))
        self.assertEqual(self.titles(self.build()), [])

    def test_sql_injection_is_found_when_encoded(self):
        for number, request in enumerate(("/a?id=1'+OR+'1'='1", "/a?id=1%2527%20OR%201=1",
                                          "/a?id=1+union+all+select+1", "/a?id=sleep(5)")):
            with self.subTest(request=request):
                self.case = f"{self.root}/case{number}.db"
                self.write("access.log", web("203.0.113.7", f"GET {request} HTTP/1.1"))
                self.assertEqual(self.titles(self.build()), ["SQL injection attempts from 203.0.113.7"])

    def test_ordinary_requests_are_not_sql_injection(self):
        self.write("access.log", "".join(web("192.0.2.1", f"GET {path} HTTP/1.1") for path in (
            "/search?q=student+union", "/search?q=select+a+plan", "/people/o'neil", "/news/sleep-better",
            "/search?q=rock+and+roll", "/union-square/select-hotel")))
        self.assertEqual(self.titles(self.build()), [])

    def test_hidden_page_search_needs_different_pages(self):
        self.write("access.log",
                   "".join(web("203.0.113.7", f"GET /{i} HTTP/1.1", 404, f"09:00:{i:02d}") for i in range(20))
                   + "".join(web("192.0.2.1", "GET /logo.png HTTP/1.1", 404, f"09:00:{i:02d}") for i in range(30)))
        self.assertEqual(self.titles(self.build()), ["Search for hidden pages from 203.0.113.7"])

    def test_address_seen_in_two_sources(self):
        self.write("auth.log", "".join(ssh(f"09:00:0{i}", "Failed") for i in range(5)))
        self.write("access.log", web("203.0.113.7", "GET / HTTP/1.1"))
        self.assertIn("203.0.113.7 appears in 2 evidence files", self.titles(self.build()))


if __name__ == "__main__":
    unittest.main()
