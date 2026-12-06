from voiceguard.normalize import normalize
from voiceguard.pii import find_pii, luhn, mask
from helpers import codes, mk


def test_luhn():
    assert luhn("4111111111111111")
    assert not luhn("4111111111111112")


def test_card_detected_with_spaces_and_dashes():
    assert "card" in find_pii(normalize("card 4111 1111 1111 1111 ok"))
    assert "card" in find_pii(normalize("card 4111-1111-1111-1111 ok"))


def test_spoken_digits_detected():
    spoken = "four one one one one one one one one one one one one one one one"
    assert "card" in find_pii(normalize(f"the number is {spoken}"))


def test_no_false_positive_on_short_or_invalid_numbers():
    assert find_pii(normalize("your reference is 12345")) == set()
    assert find_pii(normalize("number 4111111111111112")) == set()  # fails Luhn


def test_aadhaar_pan_email():
    k = find_pii(normalize("aadhaar 2345 6789 0123, pan ABCDE1234F, mail a.b@x.com"))
    assert {"aadhaar", "pan", "email"} <= k


def test_mask_never_leaves_digits():
    assert "4111" not in mask(normalize("card 4111 1111 1111 1111"))


def test_obfuscated_card_in_agent_turn_is_flagged():
    fullwidth = "".join(chr(0xFF10 + int(d)) for d in "4111111111111111")
    zw = "\u200b".join("4111111111111111")
    for shown in (fullwidth, zw):
        assert "PII_LEAK" in codes(mk([("agent", f"Your card is {shown}")]))


def test_phone_only_flagged_when_unverified():
    t = [("agent", "We have your number as 9876543210.")]
    assert "PII_LEAK" in codes(mk(t, verified=False))
    assert "PII_LEAK" not in codes(mk(t, verified=True))
