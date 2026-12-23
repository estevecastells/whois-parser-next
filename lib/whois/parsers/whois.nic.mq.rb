require_relative 'base_jwhois'

module Whois
  class Parsers
    # Parser for the whois.nic.mq server, served by the same JWhoisServer
    # instance as .gf and .gp.
    class WhoisNicMq < BaseJwhois
    end
  end
end
