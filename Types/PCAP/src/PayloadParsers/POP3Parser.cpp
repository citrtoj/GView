#include "POP3Parser.hpp"

using namespace GView::Type::PCAP;

PayloadDataParserInterface* POP3::POP3Parser::ParsePayload(const PayloadInformation& payloadInformation, ConnectionCallbackInterface* callbackInterface)
{
    const auto connPayload = payloadInformation.payload;
    if (payloadInformation.payload->size < 1)
        return nullptr;

    // orice pcap incepe cu un +OK POP server ready, cred? TODO check
    // comenzile sunt usually 3/4 litere
    // raspunsurile +OK sau -ERR

    callbackInterface->AddConnectionAppLayerName("POP3");

    const uint8* startPtr = connPayload->location;
    const uint8* endPtr   = connPayload->location + connPayload->size;

    // // sa vad cum arata
    // FILE* file = fopen("./data.txt", "w");

    while (startPtr < endPtr) {
    //     fprintf(file, "%c", *startPtr);
        startPtr++;
    }


    return nullptr;
}
