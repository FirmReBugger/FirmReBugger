#include <tcclib.h>
#include <stdint.h>

extern uint32_t reg_state[16];
extern uint32_t frb_mem_read(uint32_t read_addr, size_t size);
extern void frb_report_detected_triggered(const char *bug_id);
extern void frb_report_reached(const char *bug_id);
extern void frb_add_reflection_point(uint32_t address,
                                     void (*introspection_point)(void));

static void report_detected_triggered(const char *bug_id) {
  frb_report_detected_triggered(bug_id);
}

static void report_reached(const char *bug_id) {
  frb_report_reached(bug_id);
}

static void on_fragment_remove_headers_FRB92(void) {
  report_reached("FRB92");
  uint32_t frag = reg_state[9];
  uint32_t data = frb_mem_read(frag + 0x08, 4);
  uint32_t len = frb_mem_read(frag + 0x0c, 2);
  uint32_t hdr = (frb_mem_read(data, 1) & 0xf8) == 0xc0 ? 4 : 5;
  if (len < hdr) {
    report_detected_triggered("FRB92");
  }
}

/* CVE-2021-3322 is the sole retained Fuzzware defect in this rebuild.
 * Completion of a one-fragment datagram aliases cache->pkt with the input
 * pkt, so the following ownership transfer clears its own pkt->buffer. */
static void on_CVE_2021_3322(void) {
  report_reached("FW52");

  uint32_t cache = reg_state[4];
  uint32_t pkt = reg_state[5];
  uint32_t cached_pkt = frb_mem_read(cache + 0x30, 4);
  if (cached_pkt == pkt) {
    report_detected_triggered("FW52");
  }
}

void register_reflection_points(void) {
  frb_add_reflection_point(0x00403b70, on_CVE_2021_3322);
  frb_add_reflection_point(0x00403c6c, on_fragment_remove_headers_FRB92);
}
