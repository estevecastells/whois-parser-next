require_relative 'base_jwhois'

module Whois
  class Parsers
    # Parser for the whois.nic.gf server, served by the same JWhoisServer
    # instance as .gp and .mq.
    class WhoisNicGf < BaseJwhois
    end
  end
end
