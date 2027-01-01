# frozen_string_literal: true

require 'ipaddr'

module VPNDetection
  # Addresses that can never be VPN or proxy infrastructure, answered here
  # rather than on the network.
  module Bogon
    module_function

    # Whether an address is a bogon: private, loopback, link-local,
    # documentation, multicast or otherwise not routable on the public internet,
    # including the IPv6 equivalents and the 6to4 and Teredo ranges that wrap
    # them. An IPv6 address is judged without its zone (`fe80::1%eth0`).
    def bogon?(ip)
      ip = text_of(ip) if ip.is_a?(IPAddr)
      return false unless readable?(ip.to_s)

      addr = parse(unzoned(ip.to_s))
      return false if addr.nil?

      addr = addr.native if addr.ipv4_mapped?
      (addr.ipv4? ? v4 : v6).any? { |range| range.include?(addr) }
    end

    # The IPv4 address an IPv4-mapped IPv6 address (::ffff:a.b.c.d, in any
    # spelling) carries, dotted, and any other address as given. A server
    # listening on :: sees every IPv4 visitor in that form, which read whole is
    # inside ::ffff:0:0/96, so judging it whole would answer every such visitor
    # locally as a bogon. ::a.b.c.d is IPv4-compatible rather than mapped, and
    # stays IPv6: IPAddr#native alone would unwrap that too.
    def unmapped(ip)
      addr = ip.to_s.include?(':') ? parse(ip) : nil
      addr&.ipv4_mapped? ? addr.native.to_s : ip
    end

    # The address `ip` stands for, as the text a lookup caches, shares a request on
    # and sends: an IPv4-mapped address as the IPv4 address it carries, and any
    # other IPv6 address in its canonical text (RFC 5952: lowercase, no leading
    # zeros, the first longest run of two or more zero groups as `::`), since each
    # spelling of one address would be an entry and a request of its own. An IPv4
    # address, an address with a zone or in brackets and a string that is no
    # address are as given. So is a bogon, whose answer carries that text, bar an
    # IPv4-mapped one with no zone.
    #
    # `IPAddr#to_s` writes the canonical text. Its one departure is `::a:b` and
    # `::ffff:a:b` with a dotted tail, and those are a bogon and a mapped address.
    #
    # @api private
    def carried(ip)
      ip = text_of(ip) if ip.is_a?(IPAddr)
      return ip unless readable?(ip.to_s)
      return ip if ip.to_s.include?('%') && bogon?(ip)

      text = unmapped(ip)
      return text unless text.is_a?(String) && text.include?(':') && text.match?(PLAIN)

      addr = parse(text)
      return text unless addr&.ipv6?

      # Judged only where the two differ: bogon? tests every range, and an
      # address is usually canonical already.
      canonical = addr.to_s
      canonical == text || bogon?(text) ? text : canonical
    end

    # What an address is written with, bar a zone or brackets IPAddr also reads.
    PLAIN = /\A[\h:.]+\z/
    private_constant :PLAIN

    # Whether `text` is an IP address and nothing else: no zone, brackets or prefix.
    #
    # @api private
    def address?(text)
      readable?(text) && text.match?(PLAIN) && !parse(text).nil?
    end

    # Whether `ip` can be written as UTF-8, which a batch's body holds.
    #
    # @api private
    def utf8?(ip)
      ip.to_s.encoding.ascii_compatible? && ip.to_s.dup.force_encoding(Encoding::UTF_8).valid_encoding?
    end

    # Whether `text` can be searched at all: a UTF-16 one raises
    # Encoding::CompatibilityError from every test against ASCII.
    #
    # @api private
    def readable?(text)
      text.valid_encoding? && text.encoding.ascii_compatible?
    end

    # The location members a bogon answers 0 rather than an empty string, as the
    # API does.
    BOGON_ZEROS = { 'latitude' => 0, 'longitude' => 0, 'accuracy_radius' => 0 }.freeze

    # The answer a bogon gets, in the full shape the API serves at its widest
    # plan: every flag present and false, every detail object present and empty,
    # `web` an empty list, an empty hostname, and a location, AS, company and
    # abuse contact of empty strings, zeros and false.
    #
    # `is_bogon` marks it as computed rather than served. Note this is
    # deliberately the WIDEST shape regardless of your plan, so do not infer
    # which fields your plan includes from a bogon answer.
    def result(ip)
      # The answer is frozen all the way down. The string belongs to the caller.
      raw = { 'ip' => ip.to_s.dup, 'is_bogon' => true }
      Result::FLAGS.each { |flag| raw[flag] = false }
      Result::DETAILS.each { |detail| raw[detail] = {} }
      Result::DETAIL_LISTS.each { |detail| raw[detail] = [] }
      raw['location'] = Result::LOCATION.to_h { |member| [member, BOGON_ZEROS.fetch(member, '')] }
      raw['asn'] = Result::ASN.to_h { |member| [member, member == 'asn' ? 0 : ''] }
      raw['company'] = Result::COMPANY.to_h { |member| [member, ''] }
      raw['hostname'] = ''
      raw['abuse'] = Result::ABUSE.to_h { |member| [member, member == 'validated' ? false : ''] }
      Result.new(raw, bogon: true)
    end

    # Parsed on first use rather than at load: a consumer that never looks an
    # address up should not pay for the table.
    def v4
      @v4 ||= Bogons::V4.map { |cidr| IPAddr.new(cidr) }.freeze
    end

    def v6
      @v6 ||= Bogons::V6.map { |cidr| IPAddr.new(cidr) }.freeze
    end

    # `text` without its zone, which names the interface a link-local peer came
    # through and is no part of the address. Cut here, since IPAddr reads a zone of
    # letters, digits and `_` alone, and an interface can be `br-lan` or
    # `eth0.100`. A `]` closing a bracketed address stays, and a prefix, which holds
    # a `/`, is left whole to be refused as one.
    #
    # @api private
    def unzoned(text)
      at = text.index('%')
      return text if at.nil? || at == text.length - 1 || text.include?('/') || !text[0, at].include?(':')

      text.start_with?('[') && text.end_with?(']') ? "#{text[0, at]}]" : text[0, at]
    end

    # The one spelling IPAddr refuses and the API reads: a `::` standing for the single group before
    # five others and a dotted tail, as in `::1:2:3:4:5:1.2.3.4`.
    LONE_LEADING_GAP = /\A::(?=(?:\h{1,4}:){5}\d+\.[\d.]+\z)/
    private_constant :LONE_LEADING_GAP

    def parse(ip)
      text = ip.to_s
      # IPAddr accepts a prefix, and "10.0.0.0/8" is not an address. A byte that
      # is no UTF-8 raised a raw ArgumentError out of its parser.
      return nil if !text.valid_encoding? || text.include?('/')

      IPAddr.new(text.sub(LONE_LEADING_GAP, '0:'))
    rescue IPAddr::Error
      nil
    end

    # IPAddr#to_s drops the prefix. A network would look like its first address.
    def text_of(addr)
      full = addr.ipv4? ? 32 : 128
      addr.prefix == full ? addr.to_s : "#{addr}/#{addr.prefix}"
    end

    private_class_method :v4, :v6, :parse, :text_of
  end
end
