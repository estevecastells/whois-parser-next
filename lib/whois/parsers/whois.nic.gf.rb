require_relative 'base_jwhois'
require_relative 'registry_absence'

module Whois
  class Parsers
    # Parser for the whois.nic.gf server, served by the same JWhoisServer
    # instance as .gp and .mq.
    class WhoisNicGf < BaseJwhois
      include RegistryAbsence
    end
  end
end
