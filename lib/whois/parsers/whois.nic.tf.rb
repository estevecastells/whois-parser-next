#--
# Ruby Whois
#
# An intelligent pure Ruby WHOIS client and parser.
#
# Copyright (c) 2009-2022 Simone Carletti <weppos@weppos.net>
#++


require_relative 'base_nic_fr'
require_relative 'registry_absence'


module Whois
  class Parsers

    # Parser for the whois.nic.tf server.
    #
    # @see Whois::Parsers::Example
    #   The Example parser for the list of all available methods.
    #
    class WhoisNicTf < BaseNicFr
      include RegistryAbsence
    end

  end
end
