def calculate_risk(prediction, confidence, normal_label):

    prediction = str(prediction)

    if prediction == normal_label:
        return 0, "NORMAL"

    label = prediction.lower()

    critical = [
        "gps", "spoof", "jamming",
        "fake landing", "fake_landing"
    ]

    high = [
        "ddos", "dos", "mitm",
        "evil twin", "evil_twin",
        "replay", "deauth"
    ]

    medium = [
        "brute", "scan", "recon"
    ]

    if any(k in label for k in critical):
        base = 100

    elif any(k in label for k in high):
        base = 85

    elif any(k in label for k in medium):
        base = 65

    else:
        base = 50

    score = round(base * (0.5 + 0.5 * confidence))

    if score >= 90:
        severity = "CRITICAL"
    elif score >= 70:
        severity = "HIGH"
    elif score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return score, severity


if __name__ == "__main__":

    examples = [
        ("Normal", 0.99),
        ("Scanning", 0.95),
        ("DDoS", 0.98),
        ("GPS Spoofing", 0.99)
    ]

    print("DroneGuard Risk Engine Test")

    for label, confidence in examples:
        score, severity = calculate_risk(
            label, confidence, "Normal"
        )

        print(label, "=>", score, severity)
