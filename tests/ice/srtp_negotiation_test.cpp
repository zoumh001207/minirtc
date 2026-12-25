/*
 * Standalone test for the SRTP negotiation decision used by
 * IceTransport::NegotiateSrtp. Build and run without the full MiniRTC stack:
 *
 *   g++ -std=c++17 -Wall -Wextra -I src/ice \
 *       tests/ice/srtp_negotiation_test.cpp -o /tmp/srtp_negotiation_test
 *   /tmp/srtp_negotiation_test
 *
 * Exit code 0 means every case passed.
 */

#include <cstdio>
#include <string>

#include "ice_utils.h"

namespace {

int failures = 0;

void Check(bool ok, const char* message) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", message);
    ++failures;
  }
}

void CheckNegotiation(bool local_enable, bool fingerprint, bool capability,
                      bool require_full, bool want_accept, bool want_srtp,
                      bool want_audio_data, const char* message) {
  const auto got = minirtc::EvaluateSrtpNegotiation(local_enable, fingerprint,
                                                    capability, require_full);
  Check(got.accept == want_accept && got.enable_srtp == want_srtp &&
            got.audio_data_srtp == want_audio_data,
        message);
}

}  // namespace

int main() {
  using minirtc::ParseAudioDataSrtpCapability;

  // Full encryption: fingerprint and audio/data capability both present.
  CheckNegotiation(true, true, true, true, true, true, true,
                   "full SRTP accepted under policy");
  CheckNegotiation(true, true, true, false, true, true, true,
                   "full SRTP accepted without policy");

  // Legacy video-only peer: fingerprint but no audio/data capability.
  CheckNegotiation(true, true, false, true, false, true, false,
                   "video-only peer rejected under policy");
  CheckNegotiation(true, true, false, false, true, true, false,
                   "video-only peer accepted without policy");

  // Plaintext peer: no DTLS fingerprint.
  CheckNegotiation(true, false, false, true, false, false, false,
                   "plaintext peer rejected under policy");
  CheckNegotiation(true, false, false, false, true, false, false,
                   "plaintext peer accepted without policy");
  // A capability line without a fingerprint still cannot encrypt.
  CheckNegotiation(true, false, true, true, false, false, false,
                   "capability without fingerprint rejected under policy");

  // Local SRTP disabled: nothing can be encrypted.
  CheckNegotiation(false, true, true, true, false, false, false,
                   "local SRTP off rejected under policy");
  CheckNegotiation(false, true, true, false, true, false, false,
                   "local SRTP off accepted without policy");

  // Capability parsing: absence is legacy, malformed input is an error.
  const auto absent = ParseAudioDataSrtpCapability("v=0\r\nm=video 9\r\n");
  Check(absent.has_value() && !*absent, "absent capability parses as legacy");
  const auto present = ParseAudioDataSrtpCapability(
      "v=0\r\na=x-minirtc-audio-data-srtp:1\r\nm=video 9\r\n");
  Check(present.has_value() && *present, "capability parses as supported");
  const auto duplicate = ParseAudioDataSrtpCapability(
      "a=x-minirtc-audio-data-srtp:1\r\na=x-minirtc-audio-data-srtp:1\r\n");
  Check(!duplicate.has_value(), "duplicate capability is rejected");
  const auto unknown = ParseAudioDataSrtpCapability(
      "a=x-minirtc-audio-data-srtp:2\r\n");
  Check(!unknown.has_value(), "unknown capability version is rejected");

  if (failures == 0) std::printf("all SRTP negotiation cases passed\n");
  return failures == 0 ? 0 : 1;
}
