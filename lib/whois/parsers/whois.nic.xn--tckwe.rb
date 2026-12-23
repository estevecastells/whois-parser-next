require_relative 'whois.verisign-grs.com'
require_relative 'registry_response_safety'

module Whois
  class Parsers
    # The .コム endpoint exposes the VeriSign response shape, but this
    # adapter keeps unknown bodies out of the registered result.
    class WhoisNicXnTckwe < WhoisVerisignGrsCom
      include RegistryResponseSafety

      property_supported :status do
        if available?
          :available
        elsif registered_evidence?
          :registered
        else
          :unknown
        end
      end

      property_supported :registered? do
        status == :registered
      end

      icann_record_properties

      def response_unavailable?
        super || response_incomplete?
      end

      private

      def registered_evidence?
        content_for_scanner.match?(/^\s*Domain Name:\s*\S+/i) &&
          content_for_scanner.match?(/^\s*(?:Registry Domain ID|Creation Date|Registrar):\s*\S+/i)
      end
    end

    const_set('WhoisNicXn_tckwe', WhoisNicXnTckwe)
  end
end
