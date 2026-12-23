require_relative 'base'

module Whois
  module Scanners

    class BaseCocca2 < Base

      self.tokenizers += [
          :skip_empty_line,
          :scan_disclaimer,
          :skip_lastupdate,
          :skip_token_additionalsection,
          :skip_comment,
          :skip_no_object,
          :skip_footer,
          :skip_verdict,
          :scan_multiline_address,
          :scan_keyvalue,
      ]


      DISCLAIMER_MATCHES = [
        "TERMS OF USE:", # global
        "Terminos de Uso:", # whois.nic.hn
        "TUTILISATION:", # whois.nic.mr
        "Queda absolutamente prohibido su uso", # current whois.nic.hn footer
        "The data in the WHOIS database of Meridian", # whois.meridiantld.net
        "This information is provided", # whois.gg
        "The data in the WHOIS database of TC Registry", # whois.nic.tc
      ]

      tokenizer :scan_disclaimer do
        if @input.match?(/^#{DISCLAIMER_MATCHES.join('|')}/)
          @ast["field:disclaimer"] = @input.scan_until(/>>>/) ||
                                     # special handler for whois.nic.cx exception
                                     @input.scan_until(/\Z/)
        end
      end

      tokenizer :skip_lastupdate do
        @input.skip(/>>>(.+?)<<<\n/)
      end

      tokenizer :skip_token_additionalsection do
        @input.skip(/Additional Section\n/)
      end

      tokenizer :skip_comment do
        @input.skip(/^%.*\n/)
      end

      tokenizer :skip_no_object do
        @input.skip(/^The queried object does not exist: No Object Found\n/i)
      end

      # Verdicts that some registries print on their own line. The parsers
      # read them from the response.
      tokenizer :skip_verdict do
        @input.skip(/^(?:NOT FOUND|RESTRICTED - [^\n]+|>>> This name [^\n]+)(?:\n|\z)/)
      end

      # An address can continue on the lines that follow its key.
      tokenizer :scan_multiline_address do
        if @input.scan(/([^:\n]*Address):([^\n]*)\n((?:(?!>>>)[^:\n]*[^:\s][^:\n]*\n)+)/)
          @ast[@input[1].strip] = [@input[2], *@input[3].lines].map(&:strip).join("\n")
        end
      end

      tokenizer :skip_footer do
        @input.skip(/^For more information on domain status codes,.*\n/i)
      end

    end

  end
end
