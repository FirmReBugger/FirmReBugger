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


void BUG_FW12() {
    report_reached("FW12");
    // User provided pin argument is not bounds checked
    if (reg_state[1] >= 60) {
        report_detected_triggered("FW12");
    }
}

void BUG_FP_FW21() {
    report_reached("FP_FW21");
    // (FP) initialization race in HAL_UART_TxCpltCallback
    if (reg_state[3] == 0 && reg_state[0] == 0) {
        report_detected_triggered("FP_FW21");
    }
}

void BUG_FP_FW22() {
    report_reached("FP_FW22");
    // (FP) Uninitialized use of hi2c->pBuffPtr in I2C_ITError
    if (reg_state[2] == 0 || frb_mem_read(reg_state[4] + 0x3d, 1) == 0x20) {
        report_detected_triggered("FP_FW22");
    }
}

// -------------FW23-------------
#define GATEWAY_EBSS 0x20000a38u
#define GATEWAY_ESTACK 0x20005000u

void check_FW23_use() {
    report_reached("FW23");
    uint32_t htim = reg_state[0];
    if (htim >= GATEWAY_EBSS && htim < GATEWAY_ESTACK) {
        report_detected_triggered("FW23");
    }
}

void check_FW23_timer_obj() {
    report_reached("FW23");
    uint32_t htim = reg_state[0];
    if (htim >= GATEWAY_EBSS && htim < GATEWAY_ESTACK) {
        report_detected_triggered("FW23");
    }
}
// -------------FW23-------------

void BUG_E01_report_firmware() {
    report_reached("E01");
    uint32_t bytec = reg_state[1];
    uint32_t bufsize = frb_mem_read(reg_state[0] + 8, 4);
    if (bufsize >= 3 && bytec >= 2 * bufsize - 5) {
        report_detected_triggered("E01");
    }
}

void BUG_E01_string_data() {
    report_reached("E01");
    uint32_t bytec = reg_state[1];
    uint32_t bufsize = frb_mem_read(reg_state[0] + 8, 4);
    if (bytec != 0xffffffffu && bufsize >= 1 && bytec >= 2 * bufsize - 1) {
        report_detected_triggered("E01");
    }
}

void BUG_MF01() {
    report_reached("MF01");
    // Incorrect handling of zero length sysex messages
    if (reg_state[1] < 1) {
        report_detected_triggered("MF01");
    }
}

void BUG_FP_FRB01() {
    report_reached("FP_FRB01");
    // unitilised DMA use in I2C_Slave_STOPF
    if (reg_state[2] == 0) {
        report_detected_triggered("FP_FRB01");
    }
}

void BUG_FP_FRB02() {
    report_reached("FP_FRB02");
    // unitilised DMA use in I2C_IT_ERROR
    if (reg_state[3] == 0) {
        report_detected_triggered("FP_FRB02");
    }
}

void BUG_FRB03() {
    report_reached("FRB03");
    if (reg_state[2] >= 0x200003acu && reg_state[2] < GATEWAY_EBSS) {
        report_detected_triggered("FRB03");
    }
}

void BUG_FP_FRB04() {
    report_reached("FP_FRB04");
    // Uninitialized DMA use in I2C_MasterReceive_BTF
    if (reg_state[3] == 0 || frb_mem_read(reg_state[0] + 0x3d, 1) != 0x22) {
        report_detected_triggered("FP_FRB04");
    }
}

void BUG_FP_FRB102() {
    report_reached("FP_FRB102");
    if ((reg_state[14] & 0xfffffff0u) == 0xfffffff0u &&
        frb_mem_read(reg_state[13] + 4, 4) != reg_state[14]) {
        report_detected_triggered("FP_FRB102");
    }
}

void register_reflection_points() {
    frb_add_reflection_point(0x0800728c, BUG_FP_FRB102);
    frb_add_reflection_point(0x08002fc6, BUG_FW12);
    frb_add_reflection_point(0x0800878e, BUG_FP_FW21);
    frb_add_reflection_point(0x08008768, BUG_FP_FW21);
    frb_add_reflection_point(0x0800501c, BUG_FP_FW22);
    frb_add_reflection_point(0x0800501c, BUG_FRB03);
    frb_add_reflection_point(0x08005e72, check_FW23_use);
    frb_add_reflection_point(0x08007760, check_FW23_timer_obj);
    frb_add_reflection_point(0x0800777a, check_FW23_timer_obj);
    frb_add_reflection_point(0x080033fc, BUG_E01_report_firmware);
    frb_add_reflection_point(0x08003424, BUG_E01_string_data);
    frb_add_reflection_point(0x08003422, BUG_MF01);
    frb_add_reflection_point(0x0800515a, BUG_FP_FRB01);
    frb_add_reflection_point(0x080050da, BUG_FP_FRB01);
    frb_add_reflection_point(0x08004f8e, BUG_FP_FRB02);
    frb_add_reflection_point(0x08004e5e, BUG_FP_FRB04);
    frb_add_reflection_point(0x08004e90, BUG_FP_FRB04);
    frb_add_reflection_point(0x08004ef0, BUG_FP_FRB04);
    frb_add_reflection_point(0x08004f06, BUG_FP_FRB04);
}
