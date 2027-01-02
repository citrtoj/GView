#include "POP3Parser.hpp"

#include <cstring>
#include <deque>
#include <vector>

using namespace GView::Type::PCAP;

namespace
{
constexpr std::string_view pop3Commands[] = {
    "USER", "PASS", "QUIT", "STAT", "LIST", "RETR", "DELE", "NOOP", "RSET", "TOP", "UIDL", "APOP", "CAPA", "AUTH", "STLS"
};

struct PendingCommand
{
    std::string_view name;
    bool hasArguments;
};

bool EqualsIgnoreCase(std::string_view left, std::string_view right)
{
    if (left.size() != right.size())
        return false;

    for (size_t i = 0; i < left.size(); i++) {
        auto a = left[i];
        auto b = right[i];
        if (a >= 'a' && a <= 'z')
            a = static_cast<char>(a - 'a' + 'A');
        if (b >= 'a' && b <= 'z')
            b = static_cast<char>(b - 'a' + 'A');
        if (a != b)
            return false;
    }
    return true;
}

std::string_view TrimLeadingWhitespace(std::string_view line)
{
    const auto first = line.find_first_not_of(" \t");
    if (first == std::string_view::npos)
        return {};
    return line.substr(first);
}

std::string_view GetPOP3Command(std::string_view line, bool& hasArguments)
{
    line = TrimLeadingWhitespace(line);
    const auto commandEnd = line.find_first_of(" \t");
    const auto command = line.substr(0, commandEnd);
    hasArguments = commandEnd != std::string_view::npos &&
                   line.find_first_not_of(" \t", commandEnd) != std::string_view::npos;

    for (const auto knownCommand : pop3Commands)
        if (EqualsIgnoreCase(command, knownCommand))
            return knownCommand;
    return {};
}

bool IsStatusLine(std::string_view line)
{
    line = TrimLeadingWhitespace(line);
    return line == "+OK" || line.starts_with("+OK ") || line == "-ERR" || line.starts_with("-ERR ");
}

bool IsMultilineResponse(const PendingCommand& command)
{
    if (command.name == "CAPA" || command.name == "RETR" || command.name == "TOP")
        return true;
    if (command.name == "LIST" || command.name == "UIDL")
        return !command.hasArguments;
    return false;
}

void AddLayer(
      std::deque<StreamTcpLayer>& layers,
      std::string_view label,
      const uint8* payload,
      size_t payloadSize,
      std::string_view extractionName = {})
{
    StreamTcpLayer layer{};
    layer.name = std::make_unique<uint8[]>(label.size() + 1);
    memcpy(layer.name.get(), label.data(), label.size());
    layer.name[label.size()] = 0;
    layer.payload.location   = payload;
    layer.payload.size       = static_cast<uint32>(payloadSize);
    layer.extractionName     = extractionName;
    layers.emplace_back(std::move(layer));
}
} // namespace

PayloadDataParserInterface* POP3::POP3Parser::ParsePayload(const PayloadInformation& payloadInformation, ConnectionCallbackInterface* callbackInterface)
{
    const auto connPayload = payloadInformation.payload;
    // pop3 convo empty
    if (connPayload == nullptr || connPayload->location == nullptr || connPayload->size == 0)
        return nullptr;

    const auto* data = connPayload->location;
    const size_t size = connPayload->size; // in uint8
    size_t position = 0;
    bool foundCommand = false;
    bool awaitingRetr = false;
    std::deque<StreamTcpLayer> layers;
    std::deque<PendingCommand> pendingCommands;
    std::vector<std::string_view> commandsSeen;

    while (position < size) {
        const auto lineStart = position;
        while (position < size && data[position] != '\r' && data[position] != '\n')
            position++;
        const size_t lineEnd = position;
        // skip command end
        while (position < size && (data[position] == '\r' || data[position] == '\n'))
            position++;

        const std::string_view line(reinterpret_cast<const char*>(data + lineStart), lineEnd - lineStart);
        if (line.empty())
            continue;

        bool hasArguments = false;
        const auto command = GetPOP3Command(line, hasArguments);
        if (!command.empty()) {
            foundCommand = true;
            if (command == "RETR")
                awaitingRetr = true;
            pendingCommands.push_back({ command, hasArguments });
            if (std::find(commandsSeen.begin(), commandsSeen.end(), command) == commandsSeen.end())
                commandsSeen.push_back(command);

            const std::string label = "C: " + std::string(command);
            AddLayer(layers, label, data + lineStart, position - lineStart);
            continue;
        }

        if (line.starts_with("+ ")) {
            AddLayer(layers, "S: + (challenge)", data + lineStart, position - lineStart);
            continue;
        }

        // pushed basic commands, + challenges
        if (!IsStatusLine(line))
            continue;

        const bool isPositive = TrimLeadingWhitespace(line).starts_with("+OK");
        size_t responseEnd = position;
        size_t responseBodyStart = position;
        size_t responseBodyEnd = position;
        const bool isRetrResponse = isPositive && awaitingRetr;
        const bool isMultiline = isRetrResponse ||
                                (isPositive && !pendingCommands.empty() && IsMultilineResponse(pendingCommands.front()));
        if (isMultiline) {
            while (position < size) {
                const size_t bodyLineStart = position;
                while (position < size && data[position] != '\r' && data[position] != '\n')
                    position++;
                const size_t bodyLineEnd = position;
                while (position < size && (data[position] == '\r' || data[position] == '\n'))
                    position++;
                responseEnd = position;
                responseBodyEnd = position;

                const std::string_view bodyLine(
                      reinterpret_cast<const char*>(data + bodyLineStart), bodyLineEnd - bodyLineStart);
                if (bodyLine == ".") {
                    responseBodyEnd = bodyLineStart;
                    break;
                }
            }
        }

        if (isRetrResponse) {
            AddLayer(
                  layers,
                  "S: RETR email",
                  data + responseBodyStart,
                  responseBodyEnd - responseBodyStart,
                  "email.eml");
            awaitingRetr = false;
        } else {
            AddLayer(
                  layers,
                  isPositive ? "S: +OK" : "S: -ERR",
                  data + lineStart,
                  responseEnd - lineStart);
        }
        if (!isPositive && awaitingRetr)
            awaitingRetr = false;
        if (!pendingCommands.empty())
            pendingCommands.pop_front();
    }

    if (!foundCommand)
        return nullptr;

    auto& applicationLayers = callbackInterface->GetApplicationLayers();
    for (auto& layer : layers)
        applicationLayers.emplace_back(std::move(layer));

    callbackInterface->AddConnectionAppLayerName("POP3");

    std::string summary = "POP3: ";
    for (const auto command : commandsSeen) {
        if (summary.size() > 6)
            summary += ", ";
        summary += command;
        if (summary.size() > 80) {
            summary.resize(80);
            break;
        }
    }
    callbackInterface->AddConnectionSummary(std::move(summary));
    return this;
}
