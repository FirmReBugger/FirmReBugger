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

void on_store_fragment() {
    report_reached("HAL01");
    report_reached("HAL02");
    if ((int32_t)reg_state[2] < 0) {
        report_detected_triggered("HAL01");
    } else if (reg_state[2] > 110) {
        report_detected_triggered("HAL02");
    }
}

void on_input_payload_copy() {
    report_reached("H68");
    uint32_t buffer = reg_state[4];
    if (buffer != 0x20001e00 && reg_state[0] + reg_state[2] > buffer + 148) {
        report_detected_triggered("H68");
    }
}

void on_iphc_ext_header_copy() {
    report_reached("FRB73");
    uint32_t dest = reg_state[0];
    uint32_t end;
    if (dest >= 0x20001e00) {
        end = 0x20002300;
    } else if (dest < 0x20000f10) {
        end = 0x20000f0e;
    } else {
        end = 0x20000fc6;
    }
    if (dest + reg_state[2] > end) {
        report_detected_triggered("FRB73");
    }
}

void on_copy_frags2uip() {
    report_reached("FRB74");
    if (reg_state[0] + reg_state[2] > 0x20002300) {
        report_detected_triggered("FRB74");
    }
}

void register_reflection_points() {
    frb_add_reflection_point(frb_symbolize("store_fragment", 0x38), on_store_fragment);
    frb_add_reflection_point(frb_symbolize("input", 0x58c), on_input_payload_copy);
    frb_add_reflection_point(frb_symbolize("input", 0x440), on_iphc_ext_header_copy);
    frb_add_reflection_point(frb_symbolize("input", 0x5f4), on_copy_frags2uip);
}
