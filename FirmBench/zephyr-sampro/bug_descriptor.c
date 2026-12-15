#include <tcclib.h>
#include <stdint.h>
#include <stdbool.h>

extern uint32_t reg_state[16];
extern uint32_t frb_mem_read(uint32_t read_addr, size_t size);
extern void frb_mem_write(uint32_t write_addr, uint32_t write_value, size_t size);
extern void frb_report_detected_triggered(const char* bug_id);
extern void frb_report_reached(const char* bug_id);
extern uint32_t frb_symbolize(const char *symbol_name, uint32_t offset);
extern void frb_add_reflection_point(uint32_t address, void (*introspection_point)(void));
extern void frb_print_regs(void);

static void report_detected_triggered(const char* bug_id) {
    frb_report_detected_triggered(bug_id);
}

static void report_reached(const char* bug_id) {
    frb_report_reached(bug_id);
}


void on_CVE_2020_10064_l2_header_pull() {
  report_reached("FW46");
  uint32_t hdr_len = reg_state[7];
  uint32_t payload = reg_state[1];
  uint32_t buf_len = frb_mem_read(reg_state[0] + 0x4, 2);

  if (payload != 0 && hdr_len > buf_len) {
    report_detected_triggered("FW46");
  }
}

void on_CVE_2021_3320() {
  report_reached("FW62");
  if (reg_state[3] == 2) {
    report_detected_triggered("FW62");
  }
}

void on_CVE_2021_3322() {
  report_reached("FW64");
  uint32_t frags = frb_mem_read(reg_state[0] + 0x10, 4);
  if (frags == 0) {
    report_detected_triggered("FW64");
  }
}

void on_CVE_2021_3321() {
  report_reached("FW63");
  uint32_t type = reg_state[2];
  uint32_t frag = reg_state[11];
  uint32_t len = frb_mem_read(frag + 0xc, 2);

  if ((type == 0xc0 && len < 4) || (type == 0xe0 && len < 5)) {
    report_detected_triggered("FW63");
  }
}

void on_CVE_2021_3321_reassembled() {
  report_reached("FW63");
  uint32_t frag = reg_state[5];
  uint32_t data = frb_mem_read(frag + 0x8, 4);
  uint32_t len = frb_mem_read(frag + 0xc, 2);
  uint32_t hdr = (frb_mem_read(data, 1) & 0xf8) == 0xc0 ? 4 : 5;

  if (len < hdr) {
    report_detected_triggered("FW63");
  }
}

void on_preinit_gmac_tx_interrupt() {
  report_reached("FP_FRB30");
  // At queue0_isr+0x10, r4 is eth0_data and r8 is GMAC_ISR. Either a
  // transmit-error status (0x70) or transmit-complete status (0x80) will
  // give r4+0x48. A zero limit and NULL poll-list head prove that the IRQ
  // was injected before eth0_iface_init initialized that semaphore.
  uint32_t tx_sem = reg_state[4] + 0x48;
  uint32_t limit = frb_mem_read(tx_sem + 0xc, 4);
  uint32_t poll_head = frb_mem_read(tx_sem + 0x10, 4);
  uint32_t tx_status = reg_state[8] & 0xf0;
  if (tx_status != 0 && limit == 0 && poll_head == 0) {
    report_detected_triggered("FP_FRB30");
  }
}

void on_CVE_2021_3323_hdr_pull() {
  report_reached("FW65");
  uint32_t compressed_hdr_size = reg_state[4];
  uint32_t buf_len = frb_mem_read(reg_state[0] + 0xc, 2);

  if (compressed_hdr_size > buf_len) {
    report_detected_triggered("FW65");
  }
}

void on_net_if_config_ipv6_get() {
  report_reached("FP_H60");
  if (reg_state[0] == 0) {
    report_detected_triggered("FP_H60");
  }
}

void on_net_if_ipv6_calc_reachable_time() {
  report_reached("H61");
  if (reg_state[0] == 0) {
    report_detected_triggered("H61");
  }
}

void on_dad_timer_submit() {
  report_reached("FP_FRB18");
  // The rehosting-only failure begins when DAD work is submitted before
  // iface_ipv6_dad_init has installed dad_timeout as its handler. This root
  // predicate covers both the later NULL callback and cleared-list-node
  uint32_t dad_timer = frb_symbolize("dad_timer", 0);
  uint32_t rs_timer = frb_symbolize("rs_timer", 0);
  if ((reg_state[1] == dad_timer || reg_state[1] == rs_timer) && frb_mem_read(reg_state[1] + 0x4, 4) == 0) {
    report_detected_triggered("FP_FRB18");
  }
}

void register_reflection_points() {
    frb_add_reflection_point(0x0040e012, on_CVE_2020_10064_l2_header_pull);
    frb_add_reflection_point(0x0040dfbc, on_CVE_2021_3320);
    frb_add_reflection_point(0x00407918, on_CVE_2021_3322);
    frb_add_reflection_point(0x00404616, on_CVE_2021_3321);
    frb_add_reflection_point(0x00404826, on_CVE_2021_3321_reassembled);
    frb_add_reflection_point(0x004051c0, on_net_if_config_ipv6_get);
    frb_add_reflection_point(0x0040e76c, on_net_if_ipv6_calc_reachable_time);
    frb_add_reflection_point(0x0040d796, on_preinit_gmac_tx_interrupt);
    frb_add_reflection_point(0x0040b980, on_dad_timer_submit);
    frb_add_reflection_point(0x00407a0e, on_CVE_2021_3323_hdr_pull);
}
