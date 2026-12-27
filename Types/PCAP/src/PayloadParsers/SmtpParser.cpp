#include "SmtpParser.hpp"

using namespace GView::Type::PCAP;

PayloadDataParserInterface* SMTP::SmtpParser::ParsePayload(const PayloadInformation& payloadInformation, ConnectionCallbackInterface* callbackInterface)
{
    const auto connPayload = payloadInformation.payload;
    if (payloadInformation.payload->size < 1)
        return nullptr;


    callbackInterface->AddConnectionAppLayerName("SMTP");

    const uint8* startPtr = connPayload->location;
    const uint8* endPtr   = connPayload->location + connPayload->size;

    // // sa vad cum arata
    // FILE* file = fopen("./data.txt", "w");

    while (startPtr < endPtr) {
        // fprintf(file, "%c", *startPtr);
        startPtr++;
    }


    return nullptr;
}
