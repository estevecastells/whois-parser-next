require_relative 'base_icann_compliant'

module Whois
  class Parsers
    class WhoisNicBank < BaseIcannCompliant
      property_supported :available? do
        no_data_found? || super()
      end

      property_supported :registered? do
        status == :registered
      end

      private

      def no_data_found?
        content_for_scanner.lines.first.to_s.strip.casecmp?('No Data Found')
      end
    end
  end
end
