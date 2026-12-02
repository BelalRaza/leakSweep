"""Shannon entropy: how unpredictable a string is, in bits per character.

A string made of one repeated character has entropy 0: you can always
guess the next character. Real API keys are generated randomly, so their
characters are spread out and the entropy is high (around 4 to 6).
Human-made placeholders like "password123" sit in between.

    H = -sum(p * log2(p)) over every distinct character,
    where p = (count of that character) / (length of the string)
"""

import math
from collections import Counter


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    # abs() only turns -0.0 into 0.0 for one-character strings; entropy is never negative.
    return abs(-sum((n / length) * math.log2(n / length) for n in counts.values()))
