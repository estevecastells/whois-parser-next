require_relative 'base_identity_digital'
require_relative 'registry_absence'
module Whois
  class Parsers
    class WhoisNicMoscow < BaseIdentityDigital
      include RegistryAbsence
    end
  end
end
