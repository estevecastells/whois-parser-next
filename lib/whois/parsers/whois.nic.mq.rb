require_relative 'base_jwhois'
require_relative 'registry_absence'

module Whois
  class Parsers
    # Parser for the whois.nic.mq server, served by the same JWhoisServer
    # instance as .gf and .gp.
    class WhoisNicMq < BaseJwhois
      include RegistryAbsence
    end
  end
end
