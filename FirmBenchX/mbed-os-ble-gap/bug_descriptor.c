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

#define HCI_TR_IRX 0x20004c0cu
#define UINT16_MAX_ 0xffffu

void GD02() {
    report_reached("GD02");
    uint32_t iRx = frb_mem_read(HCI_TR_IRX, 2) & 0xffff;
    if (iRx > 3) {
        report_detected_triggered("GD02");
    }
}

void GD03() {
    report_reached("GD03");
    uint32_t len = reg_state[9];
    if (len < 3 || len > 0xfd) {
        report_detected_triggered("GD03");
    }
}

void GD04_data_alloc() {
    report_reached("GD04");
    uint32_t len = reg_state[0] & 0xffff;
    uint32_t tailroom = reg_state[1] & 0xff;
    if (len > UINT16_MAX_ - tailroom) {
        report_detected_triggered("GD04");
    }
}

void GD04_msg_alloc() {
    report_reached("GD04");
    uint32_t len = reg_state[0] & 0xffff;
    if (len > UINT16_MAX_ - 8) {
        report_detected_triggered("GD04");
    }
}

void GD04_rx_hdr() {
    report_reached("GD04");
    uint32_t hdrlen = reg_state[0] & 0xff;
    uint32_t datalen = frb_mem_read(reg_state[3] + 2, 1) & 0xff;
    if (hdrlen > UINT16_MAX_ - datalen) {
        report_detected_triggered("GD04");
    }
}

void GD04_rx_len() {
    report_reached("GD04");
    uint32_t lo = frb_mem_read(reg_state[3] + 2, 1) & 0xff;
    uint32_t hi = frb_mem_read(reg_state[3] + 3, 1) & 0xff;
    uint32_t hdrlen = reg_state[2] & 0xffff;
    if ((lo | (hi << 8)) + hdrlen > UINT16_MAX_) {
        report_detected_triggered("GD04");
    }
}

void GD05() {
    report_reached("GD05");
    if (reg_state[0] == 0) {
        report_detected_triggered("GD05");
    }
}

void GD06() {
    report_reached("GD06");
    if (reg_state[2] > 1) {
        report_detected_triggered("GD06");
    }
}

void register_reflection_points() {
    frb_add_reflection_point(0x0001c782, GD02);
    frb_add_reflection_point(0x00013f38, GD03);
    frb_add_reflection_point(0x0001c048, GD04_data_alloc);
    frb_add_reflection_point(0x0001c038, GD04_msg_alloc);
    frb_add_reflection_point(0x0001c7bc, GD04_rx_hdr);
    frb_add_reflection_point(0x0001c7c8, GD04_rx_len);
    frb_add_reflection_point(0x0001c7de, GD05);
    frb_add_reflection_point(0x000139e2, GD06);
}
