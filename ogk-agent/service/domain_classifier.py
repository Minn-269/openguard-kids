"""Small, explainable offline baseline trained on synthetic word combinations.

A multinomial naive Bayes model over distinct hostname words. Unknown words,
suffixes and repeated tokens never count as extra evidence. No browsing history
is used for training or retained by the classifier.
"""

import math
import re
from collections import Counter

# Deliberately small baseline. Validate on representative labeled data before
# interpreting this score as anything more than a hint.
TRAINING = {
    "normal": (
        "school online learning games class study",
        "family news sports games video music",
        "login bank secure account support portal",
        "daily news free books online lessons",
        "math games school quiz science library",
        "family health education kids safety",
        "official login account help secure",
        "class portal student learn support",
        "account login verify password recovery auth",
    ),
    "gambling": (
        "casino jackpot slots bonus",
        "poker casino betting chips",
        "jackpot casino roulette slots",
        "bet odds sportsbook betting",
        "cacuoc nhacai taixiu casino",
        "nhacai cacuoc bongda taixiu",
        "slots bet jackpot poker",
        "bet sportsbook bonus casino",
    ),
    "adult": (
        "adult xxx explicit videos",
        "xxx adult cams explicit",
        "nsfw explicit adult clips",
        "porn xxx adult videos",
        "phim nguoi lon nguoilon xxx",
        "adult nsfw porn cams",
        "xxx porn explicit clips",
        "nsfw xxx adult chat",
    ),
    "threats": (
        "claim prize giveaway reward",
        "urgent verify password suspended",
        "wallet verify seed recovery",
        "urgent suspended login verify",
        "prize claim reward winner",
        "password verify unlock urgent",
        "giveaway claim wallet reward",
        "nhanthuong trungthuong xacminh khuyenmai",
    ),
}
COUNTS = {key: Counter(" ".join(samples).split()) for key, samples in TRAINING.items()}
VOCAB = set().union(*COUNTS.values())
# Additive smoothing prevents any unseen word from zeroing a class.
LOG_LIKELIHOOD = {
    key: {
        word: math.log((counts[word] + 0.5) / (sum(counts.values()) + 0.5 * len(VOCAB)))
        for word in VOCAB
    }
    for key, counts in COUNTS.items()
}


def classify(domain):
    """Return (category, action) or None. Require two distinct class-specific cues to block."""
    words = set(re.findall("[a-z]+", domain.rpartition(".")[0])) & VOCAB
    if not words:
        return None
    scores = {key: sum(weights[w] for w in words) for key, weights in LOG_LIKELIHOOD.items()}
    best = max(scores, key=scores.get)
    if best == "normal":
        return None
    evidence = [w for w in words if COUNTS[best][w] >= 2 and not COUNTS["normal"][w]]
    if not evidence:
        return None
    weight = 1 / sum(math.exp(score - scores[best]) for score in scores.values())
    if weight >= 0.92 and len(evidence) >= 2:
        return best, "block"
    if weight >= 0.66:
        return best, "warn"
    return None
