# Scalar predictor · 0.2.0

This original test fixture computes 2x + 1. Its coefficients were chosen by hand.
No training data, external model, third-party weights or personal data were used.
The two JSON numbers are inert parameters for the bundled Python code.

| Fixture input | Expected output |
| --- | --- |
| 0 | 1 |
| 3.5 | 8 |
| −2 | −3 |

The fixture demonstrates release integrity only. It has no predictive validity
for real data. It has no safety testing or fairness evaluation. Do not use it
for decisions about people. The code and coefficients use Apache-2.0.
