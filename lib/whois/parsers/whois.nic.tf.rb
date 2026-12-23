#--
# Ruby Whois
#
# An intelligent pure Ruby WHOIS client and parser.
#
# Copyright (c) 2009-2022 Simone Carletti <weppos@weppos.net>
#++


require_relative 'base_nic_fr'


module Whois
  class Parsers

    # Parser for the whois.nic.tf server.
    #
    # @see Whois::Parsers::Example
    #   The Example parser for the list of all available methods.
    #
    class WhoisNicTf < BaseNicFr
      # This server answers `%% NOT FOUND` for registered domains too, such as
      # nic.tf or amazon.tf (observed on 2026-12-23), so its replies can't prove
      # that a domain is available.
      property_supported :available? do
        false
      end
    end

  end
end
