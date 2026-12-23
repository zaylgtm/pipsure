# Benchmark: pipsure on real malware

Two tests: 0.1.0 as published, then 0.1.1 on new samples after fixing what 0.1.0 missed.

# 0.1.0

Run on 23 December 2026 with 0.1.0 exactly as published on PyPI. The method was written down before
the samples were downloaded, and no rules were changed. Samples were only read, never installed or run.

Samples come from DataDog's
[malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset)
at commit `c8768edd47d3`.

## Results for 0.1.0

| Set | Tested | Dangerous | Look closer | Missed |
|---|---|---|---|---|
| Real packages that were hijacked (**some rules were written after seeing these**) | 27 | 22 (81%) | 5 (19%) | 0 |
| Malicious from the start, random, **not seen before** | 198 | 115 (58%) | 62 (31%) | 21 (11%) |
| The same, counting near-copies once | 80 | 35 (44%) | 36 (45%) | 9 (11%) |
| Random ordinary packages, as a control | 189 | 10 (5%) | 74 (39%) | 105 fine (56%) |

## How to read this

- pipsure compares a release with an older one. The hijacked packages were compared with their last
  clean version, which is what it's built for.
- The unseen packages had no clean older version, so each was compared with an empty package. That
  tests the rules on new malware, but it isn't how pipsure normally works.
- The control was tested the same way. 44% of ordinary packages were flagged too, because all of their
  code counts as new. So for the unseen set, compare the "dangerous" column: 58% against 5%.
- In normal use, a package with nothing to compare gets a warning for its first week whatever is in it.
- The unseen set has many copies of the same few attacks. One group alone is 59 of the 198. Near-copies
  are samples whose code has the same imports and calls.

## What it missed

11 of the 21 misses are copies of one attack: hidden code that is unpacked and run through names made
only of underscores. pipsure should have caught it, and that's a bug to fix.

The other 10: aliyun-ai-labs-sdk, asycn, cryptograohy, gradio-videotimeline,
instacart-roulette-daemon-client, neverinstallme, pxz, roblox-com, salamus5 and selenim. Several have
little or no code in the package itself, and some only install another package. One (aliyun-ai-labs-sdk)
appears to keep its code in an AI model file, which pipsure doesn't read.

## Method

1. Hijacked: every release in `compromised_lib`. 2 of 29 had no clean older version left on PyPI.
2. Unseen: names in `malicious_intent` sorted, then `random.Random("pipsure-0.1.0")` picked 200 of
   1,816, one release each. 2 had no package inside.
3. Control: 200 random projects from PyPI's full list of 975,656, picked by the same generator.
   11 had no files or were over 30 MB. They're assumed to be harmless and weren't checked by hand.
4. Samples were repacked into .whl or .tar.gz files where the dataset only had the unpacked folder.

Every malicious sample and its result is in [results-0.1.0.csv](results-0.1.0.csv).

# 0.1.1

Also run on 23 December 2026, on 200 **new** random packages from the same collection, leaving out the 200
above. The program was fixed before they were downloaded, and the method was written down first. The only
change since is the version number.

0.1.1 checks a package with no older version by itself, instead of only warning that it's new. That's the
main column here.

| Set | Tested | Dangerous | Look closer | Missed |
|---|---|---|---|---|
| New malicious packages | 198 | 139 (70%) | 4 (2%) | 55 (28%) |
| The same, without near-copies of the earlier 200 | 75 | 43 (57%) | 2 (3%) | 30 (40%) |
| Random ordinary packages, as a control | 655 | 8 (1.2%) | 3 (0.5%) | 644 fine (98%) |

The second row is the fairest one, because 0.1.1 was improved using the earlier 200.

Against an empty package, as in the 0.1.0 test, on the same new samples:

| Version | Dangerous | Look closer | Missed |
|---|---|---|---|
| 0.1.0 | 109 (55%) | 69 (35%) | 20 (10%) |
| 0.1.1 | 122 (62%) | 63 (32%) | 13 (7%) |

- The 27 hijacked releases gave the same result as before: 22 dangerous, 5 look closer.
- The 11 underscore misses from the first test are now all dangerous. The other 10 are still missed.
- No sample got a lower result than with 0.1.0.

## What 0.1.1 still misses

Mostly packages that openly go online or start programs, with nothing hidden. Ordinary packages do that too,
and without an older version there's nothing to show that it's new.

## Method for 0.1.1

Names in `malicious_intent` that weren't used before (1,616), sorted, then `random.Random("pipsure-0.1.1")`
picked 200, one release each. 2 had no package inside. The control was a separate random pick from PyPI, latest
file, up to 15 MB. It was run before the last small fixes, and those were partly prompted by it.

Every malicious sample is in [results-0.1.1.csv](results-0.1.1.csv).
