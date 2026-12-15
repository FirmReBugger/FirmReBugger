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


void BUG_H18() {
  // CVE-2022-39274
  report_reached("H18");
  if (reg_state[6] == 0) {
    report_detected_triggered("H18");
  }
}

void on_LoRaMacCryptoHandleJoinAccept() {
  report_reached("FP_FRB25");
  if (reg_state[3] < 0x1000) {
    report_detected_triggered("FP_FRB25");
  }
}

void on_GetLastFcntDown() {
  report_reached("FP_FRB26");
  if (frb_mem_read(0x200016b0, 4) == 0) {
    report_detected_triggered("FP_FRB26");
  }
}

static uint32_t frb69_package_base;
static uint32_t frb69_argument_slots;

void frb69_capture_package_bounds() {
  frb69_package_base = reg_state[3];
  frb69_argument_slots = frb_mem_read(reg_state[3], 1);
}

void frb69_cbpprintf_external_unbounded_index() {
  report_reached("FRB69");
  if (reg_state[5] == frb69_package_base &&
      reg_state[3] >= frb69_argument_slots) {
    report_detected_triggered("FRB69");
  }
}

// FRB69: ids_print indexes the five-entry severity table with the log
// message's three-bit level field without checking that it is a defined
// Zephyr level (0..4). Corrupt/stale log-pool metadata can therefore make the
// following load read beyond the table and pass an invalid pointer to "%s".
void frb69_ids_print_unbounded_level() {
  report_reached("FRB69");
  if (reg_state[9] > 4) {
    report_detected_triggered("FRB69");
  }
}

// The same vulnerable overwrite-mode reuse can replace a claimed message's
// package while log_output_msg2_process is still consuming it. At this call
// site r3 is the package base and package[1] is the printf format pointer.
void frb69_cbpprintf_corrupt_package() {
  report_reached("FRB69");
  uint32_t package = reg_state[3];
  // This caller always passes msg->data inside the 256-word buf32 ring.
  // Packets are contiguous and never wrap, so their declared argument words
  // must fit between the package base and the end of that ring.
  if (package < 0x200002b0 || package > 0x200006ac || (package & 3) != 0) {
    report_detected_triggered("FRB69");
    return;
  }

  uint32_t argument_slots = frb_mem_read(package, 1);
  uint32_t contiguous_words = (0x200006b0 - package) / 4;
  if (argument_slots > contiguous_words) {
    report_detected_triggered("FRB69");
    return;
  }

  uint32_t format = frb_mem_read(package + 4, 4);
  bool in_flash = format >= 0x08000000 && format < 0x08040000;
  bool in_sram = format >= 0x20000000 && format < 0x20010000;
  if (!in_flash && !in_sram) {
    report_detected_triggered("FRB69");
  }
}

// A reused package can retain a mapped format string while replacing a "%s"
// argument with a non-address scalar. Limit this Raven to strlen's cbvprintf
// call site so unrelated strlen callers are never attributed to FRB69.
void frb69_cbvprintf_corrupt_string_argument() {
  report_reached("FRB69");
  uint32_t string = reg_state[0];
  bool from_cbvprintf = reg_state[14] == 0x080018bd;
  bool in_flash = string >= 0x08000000 && string < 0x08040000;
  bool in_sram = string >= 0x20000000 && string < 0x20010000;
  if (from_cbvprintf && !in_flash && !in_sram) {
    report_detected_triggered("FRB69");
  }
}

void on_z_add_timeout_locked() {
  if (reg_state[4] != 0x200006b0) {
    return;
  }
  report_reached("FRB98");
  if (frb_mem_read(reg_state[4], 4) != 0) {
    report_detected_triggered("FRB98");
  }
}

void register_reflection_points() {
    frb_add_reflection_point(0x0800b6ce, on_z_add_timeout_locked);
    frb_add_reflection_point(0x08006c62, BUG_H18);
    frb_add_reflection_point(0x080085fe, on_LoRaMacCryptoHandleJoinAccept);
    frb_add_reflection_point(0x080081d0, on_GetLastFcntDown);
    frb_add_reflection_point(0x0800bb86, frb69_capture_package_bounds);
    frb_add_reflection_point(0x0800bbc4, frb69_cbpprintf_external_unbounded_index);
    frb_add_reflection_point(0x0800206c, frb69_ids_print_unbounded_level);
    frb_add_reflection_point(0x080021fc, frb69_cbpprintf_corrupt_package);
    frb_add_reflection_point(0x08000bb4, frb69_cbvprintf_corrupt_string_argument);
}
