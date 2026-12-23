#--
# Ruby Whois
#
# An intelligent pure Ruby WHOIS client and parser.
#
# Copyright (c) 2009-2022 Simone Carletti <weppos@weppos.net>
#++


require_relative 'base_shared3'
require_relative 'registration_shape'


module Whois
  class Parsers

    # Parser for the whois.nic.gd server.
    #
    # @see Whois::Parsers::Example
    #   The Example parser for the list of all available methods.
    #
    class WhoisNicGd < BaseShared3
      include RegistrationShape

      property_supported :available? do
        super() || content_for_scanner.match?(/^The queried object does not exist:\s*DOMAIN NOT FOUND\s*$/i)
      end

      # NEWPROPERTY
      def reserved?
        !!content_for_scanner.match(/RESTRICTED/)
      end

    end

  end
end
