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

void BUG_MF19() {
    // Stdio initialization race: __swsetup_r is about to write through a
    // read-only fake FILE object exposed by partially initialized newlib state.
    report_reached("MF19");
    uint32_t stream = reg_state[4];
    if (stream == frb_symbolize("__sf_fake_stdin", 0) ||
        stream == frb_symbolize("__sf_fake_stdout", 0) ||
        stream == frb_symbolize("__sf_fake_stderr", 0)) {
        report_detected_triggered("MF19");
    }
}

void BUG_MF19_flush() {
    // The partially published stdout has no write callback yet, and
    // __sflush_r is about to dispatch it.
    report_reached("MF19");
    uint32_t reent = frb_symbolize("impure_data", 0);
    if (reg_state[12] == 0 &&
        reg_state[4] == frb_mem_read(reent + 8, 4) &&
        frb_mem_read(reent + 24, 4) == 1) {
        report_detected_triggered("MF19");
    }
}

void BUG_MF22() {
    // _ccnl_content does not check a failed NDN-TLV reparse before wrapping
    // and caching the returned packet.
    report_reached("MF22");
    if (reg_state[0] == 0) {
        report_detected_triggered("MF22");
    }
}

void BUG_MF20() {
    // Reinitialization of shared global timer
    report_reached("MF20");
    uint32_t evtimer = frb_symbolize("ccnl_evtimer", 0);
    if (frb_mem_read(evtimer + 24, 4) != 0) {
        report_detected_triggered("MF20");
    }
}

void BUG_MF21() {
    // ccnl_face_remove must not free a face while its embedded timeout event
    // remains linked in the global evtimer list.
    report_reached("MF21");
    uint32_t face_event = reg_state[0] + 68;
    uint32_t evtimer = frb_symbolize("ccnl_evtimer", 0);
    uint32_t event = frb_mem_read(evtimer + 24, 4);

    for (uint32_t i = 0; event != 0 && i < 64; i++) {
        if (event == face_event) {
            report_detected_triggered("MF21");
            return;
        }
        if ((event & 3) != 0 || event < 0x20000000 || event >= 0x20010000) {
            return;
        }
        event = frb_mem_read(event, 4);
    }
}

void BUG_FP_FRB75() {
    report_reached("FP_FRB75");
    if (reg_state[3] == 0x0) {
        report_detected_triggered("FP_FRB75");
    }
}

void BUG_FP_FRB84_reached() {
    report_reached("FP_FRB84");
}

void BUG_FP_FRB84() {
    report_reached("FP_FRB84");
    report_detected_triggered("FP_FRB84");
}

void BUG_FRB85() {
    report_reached("FRB85");
    if (reg_state[0] > 8) {
        report_detected_triggered("FRB85");
    }
}

void BUG_FRB85_store() {
    if (reg_state[6] >= 8) {
        report_reached("FRB85");
        report_detected_triggered("FRB85");
    }
}

void BUG_FP_FRB86_reached() {
    report_reached("FP_FRB86");
}

void BUG_FP_FRB86() {
    report_reached("FP_FRB86");
    report_detected_triggered("FP_FRB86");
}

void BUG_FP_FRB88_reached() {
    report_reached("FP_FRB88");
}

void BUG_FP_FRB88() {
    report_reached("FP_FRB88");
    report_detected_triggered("FP_FRB88");
}

void on_hard_fault_default() {
    if ((reg_state[14] & 0xfffffff4u) != 0xfffffff0u || (reg_state[14] & 4u)) {
        return;
    }
    uint32_t pc = frb_mem_read(reg_state[13] + 24, 4);
    if (pc >= 0x00001260u && pc < 0x00001294u) {
        report_reached("FP_FRB96");
        report_detected_triggered("FP_FRB96");
    }
}

void FRB104() {
  report_reached("FRB104");
  uint32_t face = reg_state[0];
  uint32_t f = frb_mem_read(0x20008808 + 20, 4);
  int n = 0;
  while (f && n < 64) {
    if (f == face) {
      return;
    }
    f = frb_mem_read(f, 4);
    n++;
  }
  report_detected_triggered("FRB104");
}

void register_reflection_points() {
    frb_add_reflection_point(0x00013616, FRB104);
    frb_add_reflection_point(0x00000f44, on_hard_fault_default);
    frb_add_reflection_point(0x0001372a, BUG_MF22);
    frb_add_reflection_point(0x0001356c, BUG_MF20);
    frb_add_reflection_point(0x000168f6, BUG_MF21);
    frb_add_reflection_point(0x00012aa6, BUG_FP_FRB75);
    frb_add_reflection_point(0x00012a8e, BUG_FP_FRB75);
    frb_add_reflection_point(0x0001a0cc, BUG_MF19);
    frb_add_reflection_point(0x00019488, BUG_MF19_flush);
    frb_add_reflection_point(0x00008a14, BUG_FP_FRB84_reached);
    frb_add_reflection_point(0x00008a24, BUG_FP_FRB84);
    frb_add_reflection_point(0x000135ac, BUG_FRB85);
    frb_add_reflection_point(0x00013a3c, BUG_FRB85);
    frb_add_reflection_point(0x0000255a, BUG_FRB85_store);
    frb_add_reflection_point(0x0000ebc0, BUG_FP_FRB86_reached);
    frb_add_reflection_point(0x0000ec28, BUG_FP_FRB86);
    frb_add_reflection_point(0x00008bb4, BUG_FP_FRB88_reached);
    frb_add_reflection_point(0x00008bbe, BUG_FP_FRB88);
}
