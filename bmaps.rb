require 'httparty'
require 'colorize'
require 'json'

color = "


█▄▄ █ █▄░█ █▀▀   █▀▄▀█ ▄▀█ █▀█ █▀   ▄▀█ █▀█ █   █▀▀ █░█ █▀▀ █▀▀ █▄▀ █▀▀ █▀█
█▄█ █ █░▀█ █▄█   █░▀░█ █▀█ █▀▀ ▄█   █▀█ █▀▀ █   █▄▄ █▀█ █▄▄ █▄▄ █░█ ██▄ █▀▄

              Bing Maps API Key security scanner
"

puts color.colorize(:cyan)

# NOTE about Bing Maps vs Google Maps:
#   - A Bing Maps key is a SINGLE key valid for ALL Bing services. There is no
#     per-API scoping and no HTTP-referrer restriction like Google Cloud keys.
#   - Therefore any VALID leaked key = full access to every billable service.
#   - Bing Maps for Enterprise is deprecated (retires 2028-06-30 -> Azure Maps).
#
# Detection: every Bing REST JSON response carries an authenticationResultCode.
#   ValidCredentials  -> the KEY works (this is the real security finding)
#   InvalidCredentials / NotAuthorized -> key rejected
# A service can still fail with a valid key (e.g. a DEPRECATED endpoint returns
# HTTP 400 + errorDetails while authenticationResultCode is ValidCredentials),
# so "key valid" and "service returns data" are reported separately.

BASE = "https://dev.virtualearth.net/REST/v1"

$key_valid = false          # did any endpoint confirm the key is live?
$accessible = 0             # services that returned real data
$results = []               # [name, verdict_symbol]

# Safely masks a key for display/logging, regardless of its length.
def mask_key(key)
    return "*" * key.length if key.length <= 10
    "#{key[0, 6]}...#{key[-4, 4]}"
end

# Returns one of: :accessible, :key_valid_error, :denied, :error
def check_json(name, cost, url)
    print "#{name}  (#{cost})".ljust(52)
    result = HTTParty.get(url, no_follow: true)
    body = result.body.to_s

    auth =
        if    body.include?('"authenticationResultCode":"ValidCredentials"')   then 'ValidCredentials'
        elsif body.include?('"authenticationResultCode":"InvalidCredentials"') then 'InvalidCredentials'
        elsif body.include?('NotAuthorized')                                   then 'NotAuthorized'
        else  nil end

    if auth == 'ValidCredentials'
        $key_valid = true
        details = (JSON.parse(body)['errorDetails'] rescue nil)
        if result.code == 200 && details.to_a.empty?
            $accessible += 1
            puts "ACCESSIBLE".colorize(:yellow)
            return :accessible
        else
            reason = details ? details.join(' ') : "HTTP #{result.code}"
            puts "key valid, endpoint error: #{reason}".colorize(:light_black)
            return :key_valid_error
        end
    elsif auth
        puts "denied (#{auth})".colorize(:red)
        return :denied
    else
        puts "denied (HTTP #{result.code})".colorize(:red)
        return :denied
    end
rescue => e
    puts "error: #{e.message}".colorize(:light_black)
    return :error
end

# Static map returns an image on success, JSON/text error on failure.
def check_image(name, cost, url)
    print "#{name}  (#{cost})".ljust(52)
    result = HTTParty.get(url, no_follow: true)
    ctype = (result.headers['content-type'] || '').to_s

    if result.code == 200 && ctype.start_with?('image')
        $key_valid = true
        $accessible += 1
        puts "ACCESSIBLE".colorize(:yellow)
        return :accessible
    else
        puts "denied (HTTP #{result.code})".colorize(:red)
        return :denied
    end
rescue => e
    puts "error: #{e.message}".colorize(:light_black)
    return :error
end

def scan(apikey)
    puts "Testing key: #{mask_key(apikey)}".colorize(:light_blue)
    puts

    r = []
    # name, cost, url, image?
    endpoints = [
        ["1. Locations (Geocoding)",        "billable", "#{BASE}/Locations?q=1%20Microsoft%20Way%20Redmond%20WA&maxResults=1&key=#{apikey}", false],
        ["2. Reverse Geocode (by point)",   "billable", "#{BASE}/Locations/47.64054,-122.12934?includeEntityTypes=Address&key=#{apikey}", false],
        ["3. Elevation (List)",             "billable", "#{BASE}/Elevation/List?points=45.01,-111.06,45.01,-104.06&key=#{apikey}", false],
        ["4. Imagery Metadata (Road)",      "billable", "#{BASE}/Imagery/Metadata/Road?output=json&key=#{apikey}", false],
        ["5. Static Map image (Road)",      "billable", "#{BASE}/Imagery/Map/Road/47.6,-122.3/12?mapSize=400,400&key=#{apikey}", true],
        ["6. Routes (Directions)",          "billable", "#{BASE}/Routes?wp.0=Seattle,WA&wp.1=Redmond,WA&key=#{apikey}", false],
        ["7. Distance Matrix",              "billable", "#{BASE}/Routes/DistanceMatrix?origins=47.6,-122.3&destinations=47.64,-122.12;47.61,-122.20&travelMode=driving&key=#{apikey}", false],
        ["8. Snap to Road",                 "billable", "#{BASE}/Routes/SnapToRoad?points=47.6,-122.3;47.601,-122.301&interpolate=true&includeSpeedLimit=true&key=#{apikey}", false],
        ["9. Traffic Incidents",            "billable", "#{BASE}/Traffic/Incidents/45,-122,46,-121?key=#{apikey}", false],
        ["10. Time Zone (by point)",        "billable", "#{BASE}/TimeZone/47.6,-122.3?key=#{apikey}", false],
        ["11. Autosuggest",                 "billable", "#{BASE}/Autosuggest?query=starbu&userLocation=47.6,-122.3,1000&key=#{apikey}", false],
        ["12. Local Search",                "billable", "#{BASE}/LocalSearch/?query=coffee&userLocation=47.6,-122.3&key=#{apikey}", false],
        ["13. Local Insights",              "billable", "#{BASE}/Routes/LocalInsights?waypoint=47.6,-122.3&maxTime=5&timeUnit=minute&type=CafeRestaurant&key=#{apikey}", false],
    ]

    endpoints.each do |name, cost, url, is_img|
        verdict = is_img ? check_image(name, cost, url) : check_json(name, cost, url)
        $results << [name, verdict, url]
    end

    puts
    puts "=" * 60
    if $key_valid
        puts "KEY IS VALID / LIVE".colorize(:yellow)
        puts "#{$accessible}/#{endpoints.size} billable services ACCESSIBLE with this key.".colorize(:yellow)
        puts "(single key = full access; no per-API scoping on Bing Maps)".colorize(:light_black)
    else
        puts "Key rejected by all endpoints (invalid / not authorized).".colorize(:red)
    end
    puts "=" * 60

    write_report(apikey)
rescue Interrupt
    puts "\nLeaving the program...".red
end

# Writes a plain-text PoC file listing the accessible endpoint links.
def write_report(apikey)
    outfile = ARGV[1] && !ARGV[1].strip.empty? ? ARGV[1] : "bmaps_results.txt"
    File.open(outfile, "w") do |f|
        f.puts "Bing Maps API key scan - PoC links"
        f.puts "Key (masked): #{mask_key(apikey)}"
        f.puts "Key valid/live: #{$key_valid ? 'YES' : 'no'}"
        f.puts "Accessible services: #{$accessible}"
        f.puts "-" * 60
        f.puts
        f.puts "ACCESSIBLE (returned data - billable, working PoC links)"
        f.puts
        $results.select { |_, v, _| v == :accessible }.each do |name, _, url|
            f.puts name
            f.puts "  #{url}"
            f.puts
        end
        errs = $results.select { |_, v, _| v == :key_valid_error }
        unless errs.empty?
            f.puts "KEY VALID but endpoint error (deprecated/params - link still authenticates)"
            f.puts
            errs.each do |name, _, url|
                f.puts name
                f.puts "  #{url}"
                f.puts
            end
        end
    end
    puts "Links written to #{outfile}".colorize(:light_green)
    puts "(links contain the raw key - redact before pasting into a report)".colorize(:light_black)
rescue => e
    puts "Could not write report: #{e.message}".colorize(:red)
end

# Key from CLI arg or prompt/stdin.
apikey = ARGV[0]
if apikey.nil? || apikey.strip.empty?
    print 'Enter Your Bing Maps API Key : '
    apikey = gets&.chomp
end
abort("No API key provided.".colorize(:red)) if apikey.nil? || apikey.strip.empty?
scan(apikey.strip)
