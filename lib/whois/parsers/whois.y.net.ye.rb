require_relative 'base_icann_registry'

module Whois
  class Parsers

    # Parser for the whois.y.net.ye server.
    #
    # The record has no status, identifier or creation date, only the registrar,
    # the last update and the nameservers.
    class WhoisYNetYe < BaseIcannRegistry
      self.absence_reliable = true

      property_supported :status do
        if icann_record && icann_record.statuses.empty? && !contradicted? && registrar && nameservers.any?
          :registered
        else
          super()
        end
      end
    end

  end
end
