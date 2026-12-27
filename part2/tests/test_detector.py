import unittest

from detector import analyze, is_fake, read_email


def score(text):
    return analyze(text)["score"]


class DetectorTests(unittest.TestCase):
    def test_phishing_email_gets_high_score(self):
        with open("samples/phishing3.eml", "rb") as file:
            self.assertEqual(score(read_email(file.read())), 100)

    def test_normal_email_is_safe(self):
        with open("samples/safe1.txt", "rb") as file:
            self.assertEqual(score(read_email(file.read())), 0)

    def test_real_google_is_not_fake(self):
        self.assertFalse(is_fake("google.co.il"))
        self.assertTrue(is_fake("google.co.il.evil.com"))

    def test_real_google_images_are_not_fake(self):
        self.assertFalse(is_fake("lh3.googleusercontent.com"))

    def test_sender_name_must_match_the_address(self):
        self.assertEqual(score("From: PayPal <help@randomshop.com>"), 30)
        self.assertEqual(score("From: PayPal <service@paypal.com>"), 0)

    def test_dangerous_file_alone_is_suspicious(self):
        self.assertEqual(analyze("Attachment: virus.exe")["result"], "Suspicious")

    def test_link_without_http_is_found(self):
        self.assertEqual(score("www.paypa1.com/login"), 30)

    def test_link_that_hides_its_address(self):
        self.assertEqual(score("http://paypal.com@evil.com/login"), 30)

    def test_link_text_must_match_the_address(self):
        self.assertEqual(score('<a href="http://evil.com">https://paypal.com</a>'), 30)
        self.assertEqual(score('<a href="https://www.paypal.com/a">paypal.com</a>'), 0)

    def test_link_inside_brackets_is_found(self):
        self.assertEqual(score("(http://192.0.2.15/login)"), 30)

    def test_broken_link_does_not_crash(self):
        self.assertEqual(score("http://[bad"), 0)

    def test_number_that_is_not_an_ip(self):
        self.assertEqual(score("http://12345.67/"), 0)


if __name__ == "__main__":
    unittest.main()
