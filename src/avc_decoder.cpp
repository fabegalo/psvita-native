#include "avc_decoder.hpp"
#include "codec_api.h"
#include <stdexcept>
namespace psvn {
namespace {
std::optional<AvcPicture> ready(uint8_t* const* planes,const SBufferInfo& info){
    if(info.iBufferStatus!=1)return {};
    const auto& picture=info.UsrData.sSystemBuffer;
    return AvcPicture{planes[0],planes[1],planes[2],uint32_t(picture.iStride[0]),uint32_t(picture.iStride[1]),
                      uint32_t(picture.iWidth),uint32_t(picture.iHeight),info.uiOutYuvTimeStamp};
}
}
AvcDecoder::AvcDecoder(){
    if(WelsCreateDecoder(&decoder)||!decoder)throw std::runtime_error("H.264 decoder: out of memory");
    int silent=WELS_LOG_QUIET;decoder->SetOption(DECODER_OPTION_TRACE_LEVEL,&silent);
    SDecodingParam parameters{};
    parameters.sVideoProperty.eVideoBsType=VIDEO_BITSTREAM_AVC;
    parameters.eEcActiveIdc=ERROR_CON_DISABLE;
    if(decoder->Initialize(&parameters)){WelsDestroyDecoder(decoder);throw std::runtime_error("H.264 decoder: initialization failed");}
}
AvcDecoder::~AvcDecoder(){decoder->Uninitialize();WelsDestroyDecoder(decoder);}
std::optional<AvcPicture> AvcDecoder::decode(const uint8_t* data,uint32_t size,uint64_t timestamp,uint32_t& status){
    uint8_t* planes[3]{};SBufferInfo info{};info.uiInBsTimeStamp=timestamp;
    status=uint32_t(decoder->DecodeFrameNoDelay(data,int(size),planes,&info));
    return ready(planes,info);
}
std::optional<AvcPicture> AvcDecoder::drain(){
    int end=1,left=0;
    decoder->SetOption(DECODER_OPTION_END_OF_STREAM,&end);
    decoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER,&left);
    if(left<=0)return {};
    uint8_t* planes[3]{};SBufferInfo info{};
    decoder->FlushFrame(planes,&info);
    return ready(planes,info);
}
}
