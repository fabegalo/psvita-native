#include <psvn/runtime.hpp>
#include <algorithm>

namespace psvn {
uint16_t usse_pack_f16(uint32_t bits) {
    const uint32_t magnitude=bits&0x7fffffffu;
    const uint16_t sign=uint16_t((bits>>16)&0x8000u);
    if(!magnitude)return sign;
    const unsigned exponent=magnitude>>23;
    // Exact normal conversions are independent of the SGX rounding and denormal modes.
    if(exponent<113||exponent>142||(magnitude&0x1fffu))
        throw Fault("USSE VPCK F32 to F16 requires unverified rounding or special-value handling");
    return uint16_t(sign|((exponent-112)<<10)|((magnitude>>13)&0x3ffu));
}

uint32_t usse_mul_one(uint32_t bits) {
    auto magnitude=bits&0x7fffffffu;
    if((magnitude&&magnitude<0x00800000u)||magnitude>=0x7f800000u)
        throw Fault("USSE VMUL requires unverified denormal or special-value handling");
    return bits;
}

void Gxm::run_shader_primary(std::span<const uint8_t> gxp,std::span<uint32_t> primary,
                             std::span<const uint32_t> secondary,std::span<uint32_t> output) const {
    for(const auto& program:shaders) {
        if(!std::equal(gxp.begin(),gxp.end(),program.gxp.begin(),program.gxp.end()))continue;
        if(primary.size()<program.primary||secondary.size()<program.secondary||output.size()<program.output)
            throw Fault("USSE shader register file is too small");
        program.execute(primary.first(program.primary),secondary.first(program.secondary),output.first(program.output));
        return;
    }
    throw Fault("unprepared GXP primary program identity");
}
}
