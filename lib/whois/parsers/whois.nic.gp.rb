require_relative 'base_jwhois'

module Whois
  class Parsers
    # Parser for the whois.nic.gp server, served by the same JWhoisServer
    # instance as .gf and .mq.
    class WhoisNicGp < BaseJwhois
    end
  end
end
