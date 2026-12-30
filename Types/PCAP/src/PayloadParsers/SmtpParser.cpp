#include "SmtpParser.hpp"

using namespace GView::Type::PCAP;

enum class DataSectionState {
    NotInDataSection,
    DataCommandSentClient,
    DataCommandAcceptedServer,
    InDataSection,
};

PayloadDataParserInterface* SMTP::SmtpParser::ParsePayload(const PayloadInformation& payloadInformation, ConnectionCallbackInterface* callbackInterface)
{
    const auto connPayload = payloadInformation.payload;
    const auto connPackets = payloadInformation.packets;
    if (connPayload->size < 3 ||
        memcmp(connPayload->location, "220", 3) != 0)
    {
        return nullptr;
    }

    callbackInterface->AddConnectionAppLayerName("SMTP");
    auto& applicationLayers = callbackInterface->GetApplicationLayers();

    //FILE* file = fopen("./packets.txt", "w");
    int packetIndex = 0;
    bool isServer   = true;
    auto dataSectionState = DataSectionState::NotInDataSection;
    for (auto& packet : *connPackets) {
        if (packet.packetData.linkLayer.has_value()) {
            if (packet.packetData.linkLayer->type == LinkType::IPV4) {
                auto ipv4 = (IPv4Header*) packet.packetData.linkLayer->header;
            }
        }

        if (packet.packetData.transportLayer.has_value()) {
            if (packet.packetData.transportLayer->transportLayer == IP_Protocol::TCP) {
                auto tcp = (TCPHeader*) packet.packetData.transportLayer->transportLayerHeader;
                //if ((tcp->flags & 0b00010010) != 0) { //SYN or ACK is set
                //    continue;
                //}
            } else {
                //fprintf(file, "### non TCP transport layer ###\r\n");
                //return nullptr;
            }
        }

        if (packet.payload.size > 0) {
            // server must begin with 3 digits
            // client must begin with 4 upper case letters unless in DATA section
            /*if (!(

                ))
            {
                continue;
            }*/


            packetIndex++; 
            //fprintf(file, "### %d ###\r\n", packetIndex);

            auto startPtr = packet.payload.location;
            const auto endPtr = packet.payload.location + packet.payload.size;
            while (startPtr < endPtr) {
                //fprintf(file, "%c", *startPtr);
                startPtr += 1;
            }

            StreamTcpLayer layer = {};

            std::string name = isServer ? "S: " : "C: ";

            if (isServer) {
                if (dataSectionState == DataSectionState::DataCommandSentClient) {
                    dataSectionState = DataSectionState::DataCommandAcceptedServer;
                }
            } else {
                if (dataSectionState == DataSectionState::NotInDataSection) {
                    if (packet.payload.size >= 4 && 
                        memcmp(packet.payload.location, "DATA", 4) == 0) 
                    {
                        dataSectionState = DataSectionState::DataCommandSentClient;
                    }
                } else if (dataSectionState == DataSectionState::DataCommandAcceptedServer) {
                    dataSectionState = DataSectionState::InDataSection;
                } else if (dataSectionState == DataSectionState::InDataSection) {
                    // if the current packet ends in "\r\n.\r\n" exit data section
                }
            }


            uint32 max_payload_size    = 50;
            auto capped_payload_size = std::min(packet.payload.size, max_payload_size);
            name.append((const char*) packet.payload.location, (const size_t) packet.payload.size);

            const auto nameLen = name.length() + 1;
            layer.name         = std::make_unique<uint8[]>(nameLen);
            memcpy(layer.name.get(), name.c_str(), nameLen);

            if (dataSectionState != DataSectionState::InDataSection) {
                isServer = !isServer;
            }

            applicationLayers.emplace_back(std::move(layer));
        }
    }

    

    /*StreamTcpLayer layer = {};
    {
        const char* name = "DemoLayer";
        const auto nameLen = strlen(name) + 1;
        layer.name = std::make_unique<uint8[]>(nameLen);
        memcpy(layer.name.get(), name, nameLen);
    }

    applicationLayers.emplace_back(std::move(layer));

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

    const uint8* startPtr = connPayload->location;
    const uint8* endPtr   = connPayload->location + connPayload->size;*/

    // sa vad cum arata
    //FILE* file = fopen("./data.txt", "w");

    //while (startPtr < endPtr) {
    //    //fprintf(file, "%c", *startPtr);
    //    startPtr++;
    //}

    callbackInterface->AddConnectionSummary(std::string("SMTP Initial connection"));

    return this;
}
