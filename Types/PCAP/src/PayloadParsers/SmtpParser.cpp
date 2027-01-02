#include "SmtpParser.hpp"

using namespace GView::Type::PCAP;

enum class DataSectionState {
    Default,
    DataCommandSentClient,
    InDataSection,
};

enum class AuthSectionState {
    Default,
    AuthCommandSentClient,
    InAuthSection,
};

enum class SmtpVariant {
    SMTP,
    ESMTP,
};

static uint16 reverseByteOrder(const uint16 port) {
    return (port >> 8) + (port << 8);
}

static bool IsSmtpPort(const uint16 port) {
    return port == 25 || port == 587 || port == 465;
}

static bool PayloadStartsWithLiteral(const StreamPayload& payload, const char* literal) {
    const auto literalLength = strlen(literal);
    return payload.size >= literalLength && memcmp(payload.location, literal, literalLength) == 0;
}

static bool PayloadEndsWithLiteral(const StreamPayload& payload, const char* literal)
{
    const auto literalLength  = strlen(literal);
    const auto endingLocation = payload.location + payload.size - literalLength;
    return payload.size >= literalLength && memcmp(endingLocation, literal, literalLength) == 0;
}

static bool PayloadStartsWithResponseCode(const StreamPayload& payload) {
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
        if (!isdigit(character)) {
            return false;
        }
    }

    return true;
}

static bool PayloadStartsWithSmtpCommand(const StreamPayload& payload) {
    // command is 4 charcaters long
    const uint32 commandLength = 4;
    if (payload.size < commandLength) {
        return false;
    }

    // all command characters must be uppercase letters
    for (int i = 0; i < commandLength; i++) {
        auto character = (char) payload.location[i];
        if (!isupper(character)) {
            return false;
        }
    }

    return true;
}

static bool PayloadIsAuthKey(const StreamPayload& payload)
{
    if (payload.size < 2) {
        return false;
    }
    // last two charcters are "\r\n"
    const auto effectivePayloadSize = (size_t) payload.size - 2;

    // all key characters must be alphanumeric with potentially '=' padding at the end
    auto paddingFlag = false;
    for (int i = 0; i < effectivePayloadSize; i++) {
        auto character = (char) payload.location[i];
        if (!isalnum(character)) {
            if (character == '=') {
                paddingFlag = true;
            } else {
                return false;
            }
        } else if (paddingFlag && character != '=') {
            return false;
        }
    }

    return true;
}

static bool ValidatePacketPayload(
      const StreamPayload& payload, const bool isServer, const DataSectionState dataSectionState, const AuthSectionState authSectionState)
{
    if (isServer) {
        // Server must begin with response code
        return PayloadStartsWithResponseCode(payload);
    } else {
        // Client must begin with smtp command unless in DATA or AUTH section
        if (authSectionState == AuthSectionState::InAuthSection) {
            return PayloadIsAuthKey(payload);
        } else if (dataSectionState == DataSectionState::InDataSection) {
            return true;
        } else {
            return PayloadStartsWithSmtpCommand(payload);
        }
    }
}

static std::unique_ptr<uint8[]> StringToBoxedBytes(const std::string& str) {
    const auto length = str.length() + 1;
    auto boxedBytes   = std::make_unique<uint8[]>(length);
    memcpy(boxedBytes.get(), str.c_str(), length);
    return boxedBytes;
}

struct EmailInfo {
    std::string sender;
    std::vector<std::string> recipients;
    const uint8* contentLocation;
    size_t contentSize;
};

struct PartialEmailInfo {
    std::optional<std::string> sender     = std::nullopt;
    std::vector<std::string> recipients   = {};
    std::optional<const uint8*> contentLocation = std::nullopt;
    std::optional<size_t> contentSize     = std::nullopt;

    bool senderNeedsConfirmation    = false;
    bool recipientNeedsConfirmation = false;
    bool contentNeedsConfirmation   = false;

    std::optional<EmailInfo> TryIntoMailInfo() {
        if (!sender.has_value()) {
            return std::nullopt;
        }
        if (recipients.empty()) {
            return std::nullopt;
        }
        if (!contentLocation.has_value()) {
            return std::nullopt;
        }
        if (!contentSize.has_value()) {
            return std::nullopt;
        }

        auto result = EmailInfo {
            .sender          = std::move(sender.value()),
            .recipients      = std::move(recipients),
            .contentLocation = contentLocation.value(),
            .contentSize     = contentSize.value(),
        };

        sender          = std::nullopt;
        recipients      = {};
        contentLocation = std::nullopt;
        contentSize     = std::nullopt;

        return result;
    }
};

PayloadDataParserInterface* SMTP::SmtpParser::ParsePayload(const PayloadInformation& payloadInformation, ConnectionCallbackInterface* callbackInterface)
{
    const auto connectionPayload = payloadInformation.payload;
    const auto connectionPackets = payloadInformation.packets;
    if (!PayloadStartsWithLiteral(*connectionPayload, "220")) {
        return nullptr;
    }

    callbackInterface->AddConnectionAppLayerName("SMTP");

    std::deque<StreamTcpLayer> packetViewLayers = {};
    {
        StreamTcpLayer packetViewLayer = {};
        packetViewLayer.name           = StringToBoxedBytes("# PACKET VIEW LAYERS");
        packetViewLayers.emplace_back(std::move(packetViewLayer));
    }
    

    FILE* file = fopen("./packets.txt", "w");
    auto packetIndex      = 0;
    auto isServer         = true;
    auto dataSectionState = DataSectionState::Default;
    auto authSectionState = AuthSectionState::Default;

    std::optional<std::string> serverName = std::nullopt;
    std::optional<std::string> clientName = std::nullopt;

    auto protocolVariant = SmtpVariant::SMTP;
    auto heloCommandFlag = false;

    // always positioned at the end of the current packet
    auto connectionPayloadPosition = connectionPayload->location;

    PartialEmailInfo currentEmail = {};
    std::vector<EmailInfo> successfulEmails = {};

    for (const auto& packet : *connectionPackets) {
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
            connectionPayloadPosition += (size_t) packet.payload.size;
            if (!ValidatePacketPayload(packet.payload, isServer, dataSectionState, authSectionState)) {
                continue;
            }

            packetIndex++; 
            fprintf(file, "### %d ###\r\n", packetIndex);

            auto startPtr = packet.payload.location;
            const auto endPtr = packet.payload.location + packet.payload.size;
            while (startPtr < endPtr) {
                fprintf(file, "%c", *startPtr);
                startPtr += 1;
            }

            // Process Packet
            StreamTcpLayer packetViewLayer = {};

            std::string layerName = isServer ? "S: " : "C: ";

            if (isServer) { 
                // Server
                constexpr size_t afterCodeOffset = 4;
                const auto afterCodePosition     = packet.payload.location + afterCodeOffset;
                const auto effectivePayloadSize  = (size_t) packet.payload.size - 2;
                const auto afterCodeSize         = effectivePayloadSize - afterCodeOffset;
                if (PayloadStartsWithLiteral(packet.payload, "220") || heloCommandFlag) {
                    heloCommandFlag = false;

                    const auto spacePosition = memchr((void*) afterCodePosition, ' ', afterCodeSize);
                    if (spacePosition == nullptr) {
                        // Response contains just the server name
                        layerName.append((const char*) packet.payload.location, (size_t) packet.payload.size - 2);

                        serverName = std::string((const char*) afterCodePosition, afterCodeSize);
                    } else {
                        // Response contains additional information
                        const auto length = (uint8*) spacePosition - packet.payload.location;
                        layerName.append((const char*) packet.payload.location, (size_t) length);

                        const auto serverNameLength = (uint8*) spacePosition - afterCodePosition;
                        serverName = std::string((const char*) afterCodePosition, (size_t) serverNameLength);
                    }

                    packetViewLayer.payload.location = packet.payload.location;
                    packetViewLayer.payload.size     = packet.payload.size;
                } else {
                    layerName.append((const char*) packet.payload.location, (size_t) packet.payload.size - 2);
                }

                // Confirm envelope parts
                const auto ok = PayloadStartsWithLiteral(packet.payload, "250");
                if (currentEmail.senderNeedsConfirmation) {
                    currentEmail.senderNeedsConfirmation = false;
                    if (!ok) {
                        currentEmail.sender = std::nullopt;
                    }
                } else if (currentEmail.recipientNeedsConfirmation) {
                    currentEmail.senderNeedsConfirmation = false;
                    if (!ok) {
                        currentEmail.recipients.pop_back();
                    }
                } else if (currentEmail.contentNeedsConfirmation) {
                    currentEmail.contentNeedsConfirmation = false;
                    if (!ok) {
                        currentEmail.contentLocation = std::nullopt;
                        currentEmail.contentSize     = std::nullopt;
                    }
                }
            } else { 
                // Client
                constexpr auto afterCommandOffset = 5;
                const auto afterCommandPosition   = packet.payload.location + afterCommandOffset;
                const auto effectivePayloadSize   = (size_t) packet.payload.size - 2;
                const auto afterCommandSize       = effectivePayloadSize - afterCommandOffset;
                

                const auto helo = PayloadStartsWithLiteral(packet.payload, "HELO");
                const auto ehlo = PayloadStartsWithLiteral(packet.payload, "EHLO");
                if (helo || ehlo) {
                    layerName.append((const char*) packet.payload.location, effectivePayloadSize);
                    clientName = std::string((const char*) afterCommandPosition, afterCommandSize);
                    
                    protocolVariant = helo ? SmtpVariant::SMTP : SmtpVariant::ESMTP;
                    heloCommandFlag = true;
                } else if (dataSectionState == DataSectionState::InDataSection) {
                    layerName.append("[DATA fragment].txt");

                    packetViewLayer.payload.location = packet.payload.location;
                    packetViewLayer.payload.size     = packet.payload.size;
                } else {
                    layerName.append((const char*) packet.payload.location, (size_t) packet.payload.size - 2);
                    
                    constexpr const char* mailCommand = "MAIL FROM: ";
                    constexpr const char* rcptCommand = "RCPT TO: ";
                    if (PayloadStartsWithLiteral(packet.payload, mailCommand)) {
                        const auto mailCommandLength = strlen(mailCommand);
                        const auto senderPosition    = (const char*) packet.payload.location + mailCommandLength;
                        const auto senderLength      = effectivePayloadSize - mailCommandLength;
                        auto sender                  = std::string(senderPosition, senderLength);
                        currentEmail.sender          = std::move(sender);
                    } else if (PayloadStartsWithLiteral(packet.payload, rcptCommand)) {
                        const auto rcptCommandLength    = strlen(rcptCommand);
                        const auto recipientPosition    = (const char*) packet.payload.location + rcptCommandLength;
                        const auto recipientLength      = effectivePayloadSize - rcptCommandLength;
                        auto recipient                  = std::string(recipientPosition, recipientLength);
                        currentEmail.recipients.push_back(std::move(recipient));
                    }
                }
            }

            packetViewLayer.name = StringToBoxedBytes(layerName);

            packetViewLayers.emplace_back(std::move(packetViewLayer));
            
            // Manage State Transitions
            if (isServer) { 
                // Server
                // Manage AUTH Section
                if (authSectionState == AuthSectionState::AuthCommandSentClient) {
                    if (PayloadStartsWithLiteral(packet.payload, "334")) {
                        authSectionState = AuthSectionState::InAuthSection;
                    } else {
                        authSectionState = AuthSectionState::Default;
                    }
                } else if (authSectionState == AuthSectionState::InAuthSection) {
                    if (!PayloadStartsWithLiteral(packet.payload, "334")) {
                        authSectionState = AuthSectionState::Default;
                    }
                }

                // Manage DATA Section
                if (dataSectionState == DataSectionState::DataCommandSentClient) {
                    if (PayloadStartsWithLiteral(packet.payload, "354")) {
                        dataSectionState = DataSectionState::InDataSection;
                        currentEmail.contentLocation = connectionPayloadPosition;
                    } else {
                        dataSectionState = DataSectionState::Default;
                    }
                }
            } else { 
                // Client
                // Manage AUTH Section
                if (authSectionState == AuthSectionState::Default) {
                    if (PayloadStartsWithLiteral(packet.payload, "AUTH LOGIN")) {
                        authSectionState = AuthSectionState::AuthCommandSentClient;
                    }
                }

                // Manage DATA Section
                if (dataSectionState == DataSectionState::Default) {
                    if (PayloadStartsWithLiteral(packet.payload, "DATA")) {
                        dataSectionState = DataSectionState::DataCommandSentClient;
                    }
                } else if (dataSectionState == DataSectionState::InDataSection) {
                    if (PayloadEndsWithLiteral(packet.payload, "\r\n.\r\n")) {
                        dataSectionState = DataSectionState::Default;
                        if (currentEmail.contentLocation.has_value()) {
                            const auto endRowLength  = strlen(".\r\n");
                            currentEmail.contentSize = connectionPayloadPosition - endRowLength - currentEmail.contentLocation.value();
                            
                            auto successfulEmail = currentEmail.TryIntoMailInfo();
                            if (successfulEmail.has_value()) {
                                successfulEmails.push_back(std::move(successfulEmail.value()));
                            }
                        }
                    }
                }
            }

            if (!(!isServer && dataSectionState == DataSectionState::InDataSection)) {
                isServer = !isServer;
            }
        }
    }

    const uint8* startPtr = connectionPayload->location;
    const uint8* endPtr   = connectionPayload->location + connectionPayload->size;

    // sa vad cum arata
    FILE* file1 = fopen("./data.txt", "w");

    while (startPtr < endPtr) {
        fprintf(file1, "%c", *startPtr);
        startPtr++;
    }

    std::ostringstream summary = {};

    summary << (protocolVariant == SmtpVariant::SMTP ? "SMTP" : "ESMTP")
            << " connection between " << clientName.value_or("N/A") << " (Client) and "
            << serverName.value_or("N/A") << " (Server): " << successfulEmails.size()
            << " sent email" << (successfulEmails.size() == 1 ? "" : "s");

    callbackInterface->AddConnectionSummary(summary.str());

    auto& applicationLayers = callbackInterface->GetApplicationLayers();

    std::deque<StreamTcpLayer> contentViewLayers = {};

    {
        StreamTcpLayer contentViewLayer = {};
        contentViewLayer.name           = StringToBoxedBytes("# CONTENT VIEW LAYERS");
        contentViewLayers.emplace_back(std::move(contentViewLayer));
    }

    auto emailIndex = 0;
    for (const auto& email : successfulEmails) {
        emailIndex += 1;

        StreamTcpLayer contentViewLayer = {};
        std::ostringstream formatedString = {};

        formatedString << "Email " << emailIndex;
        contentViewLayer.name = StringToBoxedBytes(formatedString.str());
        contentViewLayers.emplace_back(std::move(contentViewLayer));

        formatedString   = {};
        contentViewLayer = {};

        formatedString << "Sender: " << email.sender;
        contentViewLayer.name = StringToBoxedBytes(formatedString.str());
        contentViewLayers.emplace_back(std::move(contentViewLayer));

        formatedString   = {};
        contentViewLayer = {};

        if (email.recipients.size() == 1) {
            formatedString << "Recipient: " << email.recipients[0];
            contentViewLayer.name = StringToBoxedBytes(formatedString.str());
            contentViewLayers.emplace_back(std::move(contentViewLayer));

            formatedString   = {};
            contentViewLayer = {};
        } else {
            contentViewLayer.name = StringToBoxedBytes("Recipients: ");
            contentViewLayers.emplace_back(std::move(contentViewLayer));

            contentViewLayer = {};

            for (auto& recipient : email.recipients) {
                formatedString << " - " << recipient;
                contentViewLayer.name = StringToBoxedBytes(formatedString.str());
                contentViewLayers.emplace_back(std::move(contentViewLayer));

                formatedString   = {};
                contentViewLayer = {};
            }
        }

        contentViewLayer.name             = StringToBoxedBytes("[Contents].eml");
        contentViewLayer.payload.location = email.contentLocation;
        contentViewLayer.payload.size     = (uint32) email.contentSize;
        contentViewLayers.emplace_back(std::move(contentViewLayer));

        formatedString   = {};
        contentViewLayer = {};
        //GView::
        //Pointer<TabPage> panel = Pointer()
        //callbackInterface->AddPanel();
    }


    // append and move contentViewLayers
    applicationLayers.insert(
        applicationLayers.end(), 
        std::make_move_iterator(contentViewLayers.begin()), 
        std::make_move_iterator(contentViewLayers.end())
    );
    contentViewLayers.clear();

    // append and move packetViewLayers
    applicationLayers.insert(
        applicationLayers.end(), 
        std::make_move_iterator(packetViewLayers.begin()), 
        std::make_move_iterator(packetViewLayers.end())
    );
    packetViewLayers.clear();

    return this;
}
