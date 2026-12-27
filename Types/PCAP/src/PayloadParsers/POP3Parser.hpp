#pragma once

#include "API.hpp"

namespace GView::Type::PCAP::POP3
{

struct POP3Parser : public PayloadDataParserInterface {
    std::string GetProtocolName() const override
    {
        return "POP3";
    }

    PayloadDataParserInterface* ParsePayload(const PayloadInformation& payloadInformation, ConnectionCallbackInterface* callbackInterface) override;
};
} // namespace GView::Type::PCAP::POP3