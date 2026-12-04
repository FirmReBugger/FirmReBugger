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

static bool in_code(uint32_t addr) {
    return addr >= 0x0800c080 && addr < 0x08015340;
}

void BUG_FW27() {
    report_reached("FW27");
    if (reg_state[3] > 64) {
        report_detected_triggered("FW27");
    }
}

void BUG_FP_FW45() {
    report_reached("FP_FW45");
    if (reg_state[2] > 2) {
        report_detected_triggered("FP_FW45");
    }
}

void BUG_MF04() {
    report_reached("MF04");
    if (reg_state[1] > 1) {
        report_detected_triggered("MF04");
    }
}

void BUG_S04() {
    report_reached("S04");
    report_detected_triggered("S04");
}

void BUG_FRB79() {
    report_reached("FRB79");
    report_detected_triggered("FRB79");
}

void BUG_FP_FRB06() {
    report_reached("FP_FRB06");
    if (!in_code(reg_state[4])) {
        report_detected_triggered("FP_FRB06");
    }
}

void BUG_FP_FRB07() {
    report_reached("FP_FRB07");
    if (!in_code(reg_state[4])) {
        report_detected_triggered("FP_FRB07");
    }
}

void BUG_FP_FRB08() {
    report_reached("FP_FRB08");
    if (!in_code(reg_state[4])) {
        report_detected_triggered("FP_FRB08");
    }
}

void register_reflection_points() {
    frb_add_reflection_point(0x0800d65e, BUG_FW27);
    frb_add_reflection_point(0x0800fc2c, BUG_FP_FW45);
    frb_add_reflection_point(0x08011c10, BUG_MF04);
    frb_add_reflection_point(0x080129b8, BUG_S04);
    frb_add_reflection_point(0x080129c6, BUG_S04);
    frb_add_reflection_point(0x080129cc, BUG_S04);
    frb_add_reflection_point(0x080129fa, BUG_S04);
    frb_add_reflection_point(0x08012afe, BUG_FRB79);
    frb_add_reflection_point(0x08012b04, BUG_FRB79);
    frb_add_reflection_point(0x08012b16, BUG_FRB79);
    frb_add_reflection_point(0x08012b22, BUG_FRB79);
    frb_add_reflection_point(0x08012b36, BUG_FRB79);
    frb_add_reflection_point(0x08012b42, BUG_FRB79);
    frb_add_reflection_point(0x0800f29c, BUG_FP_FRB06);
    frb_add_reflection_point(0x0800f2d4, BUG_FP_FRB07);
    frb_add_reflection_point(0x0800f1f2, BUG_FP_FRB08);
}
