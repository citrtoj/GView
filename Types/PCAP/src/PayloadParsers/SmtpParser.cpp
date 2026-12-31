#include "SmtpParser.hpp"

using namespace GView::Type::PCAP;

enum class DataSectionState {
    Default,
    DataCommandSentClient,
    DataCommandAcceptedServer,
    InDataSection,
};

static uint16 reverseByteOrder(uint16 port) {
    return (port >> 8) + (port << 8);
}

static bool IsSmtpPort(uint16 port) {
    return port == 25 || port == 587 || port == 465;
}

static bool PayloadBeginsWithLiteral(const StreamPayload& payload, const char* literal) {
    const auto literalLength = strlen(literal);
    return payload.size >= literalLength && memcmp(payload.location, literal, literalLength) == 0;
}

static bool PayloadEndsWithLiteral(const StreamPayload& payload, const char* literal)
{
    const auto literalLength  = strlen(literal);
    const auto endingLocation = payload.location + payload.size - literalLength;
    return payload.size >= literalLength && memcmp(endingLocation, literal, literalLength) == 0;
}

static bool PayloadBeginsWithResponseCode(const StreamPayload& payload) {
    // response code is 3 charcaters long
    const uint32 responseCodeLength = 3;
    if (payload.size < responseCodeLength) {
        return false;
    }

    // first character must be 2, 3, 4 or 5
    auto firstCharacter = (char) payload.location[0];
    if (!('2' <= firstCharacter && firstCharacter <= '5')) {
        return false;
    }

    // next two characters must be digits
    for (int i = 1; i < responseCodeLength; i++) {
        auto character = (char) payload.location[i];
        if (!('0' <= character && character <= '9')) {
            return false;
        }
    }

    return true;
}

static bool PayloadBeginsWithSmtpCommand(const StreamPayload& payload) {
    // command is 4 charcaters long
    const uint32 commandLength = 4;
    if (payload.size < commandLength) {
        return false;
    }

    // all command characters must be uppercase letters
    for (int i = 0; i < commandLength; i++) {
        auto character = (char) payload.location[i];
        if (!('A' <= character && character <= 'Z')) {
            return false;
        }
    }

    return true;
}

static std::unique_ptr<uint8[]> StringToBoxedBytes(std::string str) {
    const auto length = str.length() + 1;
    auto boxedBytes   = std::make_unique<uint8[]>(length);
    memcpy(boxedBytes.get(), str.c_str(), length);
    return boxedBytes;
}

PayloadDataParserInterface* SMTP::SmtpParser::ParsePayload(const PayloadInformation& payloadInformation, ConnectionCallbackInterface* callbackInterface)
{
    const auto connectionPayload = payloadInformation.payload;
    const auto connectionPackets = payloadInformation.packets;
    if (!PayloadBeginsWithLiteral(*connectionPayload, "220")) {
        return nullptr;
    }

    callbackInterface->AddConnectionAppLayerName("SMTP");
    auto& applicationLayers = callbackInterface->GetApplicationLayers();

    FILE* file = fopen("./packets.txt", "w");
    auto packetIndex      = 0;
    auto isServer         = true;
    auto dataSectionState = DataSectionState::Default;
    for (auto& packet : *connectionPackets) {
        if (packet.payload.size == 0) {
            continue;
        }
        // Link Layer
        /*
        if (packet.packetData.linkLayer.has_value()) {
            if (packet.packetData.linkLayer->type == LinkType::IPV4) {
                auto ipv4 = (IPv4Header*) packet.packetData.linkLayer->header;
            }
        }
        */

        // Transport Layer
        if (packet.packetData.transportLayer.has_value()) {
            if (packet.packetData.transportLayer->transportLayer == IP_Protocol::TCP) {
                auto tcp = (TCPHeader*) packet.packetData.transportLayer->transportLayerHeader;
                auto sourcePort = reverseByteOrder(tcp->sPort);
                auto destinationPort = reverseByteOrder(tcp->dPort);
                // Server Port must be an SMTP valid port
                if (!(
                    (isServer && IsSmtpPort(sourcePort)) || 
                    (!isServer && IsSmtpPort(destinationPort))
                )) {
                    return nullptr;
                }
            } else {
                // SMTP must run on top of a TCP connection
                return nullptr;
            }
        }

        // Application Layer
        if (packet.payload.size > 0) {
            // Server must begin with response code
            // Client must begin with smtp command unless in DATA section
            //if (!(
            //    (isServer && PayloadBeginsWithResponseCode(packet.payload)) ||
            //    (!isServer && (
            //        (dataSectionState != DataSectionState::InDataSection && PayloadBeginsWithSmtpCommand(packet.payload)) ||
            //        dataSectionState == DataSectionState::InDataSection
            //    )) 
            //)) {
            //    //return nullptr;
            //    continue;
            //}


            packetIndex++; 
            fprintf(file, "### %d ###\r\n", packetIndex);

            auto startPtr = packet.payload.location;
            const auto endPtr = packet.payload.location + packet.payload.size;
            while (startPtr < endPtr) {
                fprintf(file, "%c", *startPtr);
                startPtr += 1;
            }

            StreamTcpLayer layer = {};

            std::string name = isServer ? "S: " : "C: ";

            if (isServer) { // Server Response
                if (dataSectionState == DataSectionState::DataCommandSentClient) {
                    if (PayloadBeginsWithLiteral(packet.payload, "354")) {
                        dataSectionState = DataSectionState::DataCommandAcceptedServer;
                    } else {
                        dataSectionState = DataSectionState::Default;
                    }
                }
            } else { // Client Command
                if (dataSectionState == DataSectionState::Default) {
                    if (PayloadBeginsWithLiteral(packet.payload, "DATA")) {
                        dataSectionState = DataSectionState::DataCommandSentClient;
                    }
                } else if (dataSectionState == DataSectionState::DataCommandAcceptedServer) {
                    dataSectionState = DataSectionState::InDataSection;
                } else if (dataSectionState == DataSectionState::InDataSection) {
                    if (PayloadEndsWithLiteral(packet.payload, "\r\n.\r\n")) {
                        dataSectionState = DataSectionState::Default;
                    }
                }
            }


            uint32 max_payload_size    = 50;
            auto capped_payload_size = std::min(packet.payload.size, max_payload_size);
            name.append((const char*) packet.payload.location, (const size_t) packet.payload.size);

            const auto nameLen = name.length() + 1;
            layer.name         = std::make_unique<uint8[]>(nameLen);
            memcpy(layer.name.get(), name.c_str(), nameLen);

            applicationLayers.emplace_back(std::move(layer));

            if (dataSectionState != DataSectionState::InDataSection) {
                isServer = !isServer;
            }

            
        }
    }

    

    /*
    layer = {};
    {
        const char* name = "2nd DemoLayer";
        const auto name_len = strlen(name) + 1;
        layer.name = std::make_unique<uint8[]>(name_len);
        memcpy(layer.name.get(), name, name_len);

        const char* data = "Here is some data for you to view";
        layer.payload.size = uint32(strlen(data) + 1);
        auto heapData = new uint8[layer.payload.size];
        memcpy(heapData, data, layer.payload.size);
        layer.payload.location = heapData;
    }

    applicationLayers.emplace_back(std::move(layer));
    */
    const uint8* startPtr = connectionPayload->location;
    const uint8* endPtr   = connectionPayload->location + connectionPayload->size;

    // sa vad cum arata
    FILE* file1 = fopen("./data.txt", "w");

    while (startPtr < endPtr) {
        fprintf(file1, "%c", *startPtr);
        startPtr++;
    }

    callbackInterface->AddConnectionSummary(std::string("SMTP Initial connection"));

    return this;
}
