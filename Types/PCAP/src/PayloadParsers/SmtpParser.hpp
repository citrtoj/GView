#pragma once

#include "API.hpp"

namespace GView::Type::PCAP::SMTP
{

struct SmtpParser : public PayloadDataParserInterface {
    std::string GetProtocolName() const override
    {
        return "SMTP";
    }

    PayloadDataParserInterface* ParsePayload(const PayloadInformation& payloadInformation, ConnectionCallbackInterface* callbackInterface) override;
};
} // namespace GView::Type::PCAP::SMTP