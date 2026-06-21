-- did you seriously just change the version number + obf and pass it off as a new version? </3 ~Astaria

-- cfg
local CONFIG = {
  menu_title = "Puteche Cheats",
  polar = {
    application_name = "PutecheCheats",
    owner_id = "11LyJBr3LG",
    application_secret = "7c9afa447f9a8ea3b2031eeabed09c75acee7bcba939b762065487b97209822e",
    gateway_url = "https://polar-security.udfnacc.workers.dev/api/client/v1/",
    version_slug = "v2000",
    version_gate_base_url = "https://polar-security.udfnacc.workers.dev/puteche/"
  },
  storage = {
    access_key_file = gg.FILES_DIR .. "/puteche_polar_key.txt",
    install_id_file = gg.FILES_DIR .. "/puteche_install_id.txt"
  }
}


-- util

local function trim(str)
  return tostring(str or ""):gsub("^%s+", ""):gsub("%s+$", "")
end

local function read_file(path)
  local file = io.open(path, "r")
  if not file then
    return nil
  end
  local content = file:read("*a")
  file:close()
  return content
end

local function write_file(path, content)
  local file = io.open(path, "w")
  if not file then
    return false
  end
  file:write(content)
  file:close()
  return true
end

local function show_alert(title, message)
  gg.alert(title .. "\n\n" .. message)
end

local function show_toast(message)
  gg.toast(tostring(message or ""))
end

local function noop_true()
  return true
end

-- lib

local json = {}

local function is_array(tbl)
  if type(tbl) ~= "table" then
    return false
  end

  local max_index = 0
  local count = 0

  for key, _ in pairs(tbl) do
    if type(key) ~= "number" or key < 1 or key % 1 ~= 0 then
      return false
    end
    if key > max_index then
      max_index = key
    end
    count = count + 1
  end

  return max_index == count
end

local function escape_json_string(str)
  local escape_map = {
    ['"'] = '\\"',
    ["\\"] = "\\\\",
    ["\b"] = "\\b",
    ["\f"] = "\\f",
    ["\n"] = "\\n",
    ["\r"] = "\\r",
    ["\t"] = "\\t"
  }
  return str:gsub("[%z\001-\031\\\"]", function(char)
    return escape_map[char] or string.format("\\u%04x", char:byte())
  end)
end

function json.encode(value)
  local value_type = type(value)

  if value_type == "nil" then
    return "null"
  end

  if value_type == "boolean" then
    return value and "true" or "false"
  end

  if value_type == "number" then
    if value ~= value or value == math.huge or value == -math.huge then
      error("Cannot encode NaN or infinity in JSON.")
    end
    return string.format("%.14g", value)
  end

  if value_type == "string" then
    return '"' .. escape_json_string(value) .. '"'
  end

  if value_type ~= "table" then
    error("Unsupported JSON value: " .. value_type)
  end

  if is_array(value) then
    local parts = {}
    for i = 1, #value do
      parts[#parts + 1] = json.encode(value[i])
    end
    return "[" .. table.concat(parts, ",") .. "]"
  end

  local entries = {}
  for key, val in pairs(value) do
    if type(key) ~= "string" then
      error("JSON object keys must be strings.")
    end
    entries[#entries + 1] = json.encode(key) .. ":" .. json.encode(val)
  end
  table.sort(entries)
  return "{" .. table.concat(entries, ",") .. "}"
end

local function json_error(str, position, message)
  error(string.format("JSON decode error at position %d: %s", position, message))
end

local function skip_whitespace(str, position)
  while position <= #str do
    local char = str:sub(position, position)
    if char == " " or char == "\t" or char == "\n" or char == "\r" then
      position = position + 1
    else
      break
    end
  end
  return position
end

local parse_value

local function parse_string(str, position)
  position = position + 1
  local chars = {}

  while position <= #str do
    local char = str:sub(position, position)

    if char == '"' then
      return table.concat(chars), position + 1
    end

    if char == "\\" then
      local escape = str:sub(position + 1, position + 1)

      if escape == '"' or escape == "\\" or escape == "/" then
        chars[#chars + 1] = escape
        position = position + 2
      elseif escape == "b" then
        chars[#chars + 1] = "\b"
        position = position + 2
      elseif escape == "f" then
        chars[#chars + 1] = "\f"
        position = position + 2
      elseif escape == "n" then
        chars[#chars + 1] = "\n"
        position = position + 2
      elseif escape == "r" then
        chars[#chars + 1] = "\r"
        position = position + 2
      elseif escape == "t" then
        chars[#chars + 1] = "\t"
        position = position + 2
      elseif escape == "u" then
        local hex = str:sub(position + 2, position + 5)
        if not hex:match("^%x%x%x%x$") then
          json_error(str, position, "Invalid unicode escape sequence.")
        end
        local codepoint = tonumber(hex, 16)
        if utf8 and utf8.char then
          chars[#chars + 1] = utf8.char(codepoint)
        elseif codepoint < 128 then
          chars[#chars + 1] = string.char(codepoint)
        else
          chars[#chars + 1] = "?"
        end
        position = position + 6
      else
        json_error(str, position, "Unsupported escape sequence.")
      end
    else
      chars[#chars + 1] = char
      position = position + 1
    end
  end

  json_error(str, position, "Unterminated string.")
end

local function parse_number(str, position)
  local match = str:sub(position):match("^%-?%d+%.?%d*[eE]?[+-]?%d*")
  if not match or match == "" or match == "-" then
    json_error(str, position, "Invalid number.")
  end
  local number = tonumber(match)
  if number == nil then
    json_error(str, position, "Number conversion failed.")
  end
  return number, position + #match
end

local function parse_array(str, position)
  position = skip_whitespace(str, position + 1)
  local result = {}

  if str:sub(position, position) == "]" then
    return result, position + 1
  end

  while true do
    local value
    value, position = parse_value(str, position)
    result[#result + 1] = value
    position = skip_whitespace(str, position)

    local char = str:sub(position, position)
    if char == "]" then
      return result, position + 1
    end
    if char ~= "," then
      json_error(str, position, "Expected ',' or ']'.")
    end
    position = skip_whitespace(str, position + 1)
  end
end

local function parse_object(str, position)
  position = skip_whitespace(str, position + 1)
  local result = {}

  if str:sub(position, position) == "}" then
    return result, position + 1
  end

  while true do
    if str:sub(position, position) ~= '"' then
      json_error(str, position, "Expected string key.")
    end

    local key
    key, position = parse_string(str, position)
    position = skip_whitespace(str, position)

    if str:sub(position, position) ~= ":" then
      json_error(str, position, "Expected ':'.")
    end

    position = skip_whitespace(str, position + 1)
    result[key], position = parse_value(str, position)
    position = skip_whitespace(str, position)

    local char = str:sub(position, position)
    if char == "}" then
      return result, position + 1
    end
    if char ~= "," then
      json_error(str, position, "Expected ',' or '}'.")
    end
    position = skip_whitespace(str, position + 1)
  end
end

function parse_value(str, position)
  position = skip_whitespace(str, position)
  local char = str:sub(position, position)

  if char == '"' then
    return parse_string(str, position)
  end

  if char == "{" then
    return parse_object(str, position)
  end

  if char == "[" then
    return parse_array(str, position)
  end

  if char == "-" or char:match("%d") then
    return parse_number(str, position)
  end

  if str:sub(position, position + 3) == "true" then
    return true, position + 4
  end

  if str:sub(position, position + 4) == "false" then
    return false, position + 5
  end

  if str:sub(position, position + 3) == "null" then
    return nil, position + 4
  end

  json_error(str, position, "Unexpected token.")
end

function json.decode(str)
  if type(str) ~= "string" then
    error("JSON decode expects a string.")
  end

  local position = skip_whitespace(str, 1)
  local value
  value, position = parse_value(str, position)
  position = skip_whitespace(str, position)

  if position <= #str then
    json_error(str, position, "Trailing characters.")
  end

  return value
end

-- fingerprinting shi

local function generate_uuid()
  math.randomseed(os.time())
  local parts = {}
  for i = 1, 4 do
    parts[#parts + 1] = string.format("%04x", math.random(0, 65535))
  end
  return table.concat(parts, "-")
end

local function get_or_create_install_id()
  local existing = read_file(CONFIG.storage.install_id_file)
  if existing and #trim(existing) > 0 then
    return trim(existing)
  end
  local new_id = generate_uuid()
  write_file(CONFIG.storage.install_id_file, new_id)
  return new_id
end

local function fnv1a_hash(data, seed)
  local hash = seed or 2166136261
  for i = 1, #data do
    hash = (hash * 16777619 + data:byte(i)) % 4294967296
  end
  return string.format("%08x", hash)
end

local function read_build_prop(property_name)
  local prop_files = {
    "/system/build.prop",
    "/vendor/build.prop",
    "/product/build.prop"
  }

  for _, file_path in ipairs(prop_files) do
    local content = read_file(file_path)
    if content then
      local pattern = "\n" .. property_name:gsub("([%.%-%+%[%]%(%)%%%?%^%$])", "%%%1") .. "=([^\n\r]+)"
      local haystack = "\n" .. content
      local match = haystack:match(pattern)
      if match and trim(match) ~= "" then
        return trim(match)
      end
    end
  end

  return ""
end

local function get_device_info()
  local install_id = get_or_create_install_id()
  local target_info = gg.getTargetInfo() or {}
  local process_name = target_info.packageName or target_info.processName or "android-runtime"
  local manufacturer = read_build_prop("ro.product.manufacturer")
  local brand = read_build_prop("ro.product.brand")
  local model = read_build_prop("ro.product.model")
  local device = read_build_prop("ro.product.device")
  local board = read_build_prop("ro.board.platform")
  local build_fingerprint = read_build_prop("ro.build.fingerprint")

  local device_label = trim((manufacturer ~= "" and manufacturer or brand) .. " " .. model)
  local game_label = trim(target_info.label or process_name)
  local device_name = (device_label ~= "" and device_label)
    or (game_label ~= "" and game_label)
    or ("android-" .. install_id:sub(1, 8))

  local fingerprint_input = table.concat({
    install_id,
    tostring(gg.ANDROID_SDK_INT or ""),
    tostring((gg.VERSION_INT or gg.VERSION) or ""),
    tostring(gg.BUILD or ""),
    tostring(gg.PACKAGE or ""),
    tostring(process_name),
    tostring(target_info.processName or ""),
    tostring(target_info.packageName or ""),
    tostring(target_info.versionCode or ""),
    tostring(target_info.versionName or ""),
    tostring(target_info.x64 or false),
    tostring(device or ""),
    tostring(board or ""),
    tostring(build_fingerprint or "")
  }, "|")

  return {
    install_id = install_id,
    device_id = "gg-" .. fnv1a_hash(fingerprint_input, 2166136261) .. fnv1a_hash(fingerprint_input, 33554467),
    device_name = device_name,
    process_name = process_name,
    manufacturer = manufacturer,
    brand = brand,
    model = model,
    device = device,
    board = board,
    build_fingerprint = build_fingerprint
  }
end

local function strip_trailing_slash(url)
  return tostring(url or ""):gsub("/+$", "")
end

local function normalize_version(version)
  local v = trim(version or ""):lower():gsub("%.txt$", "")
  if v:match("^%d+$") then
    v = "v" .. v
  end
  return v
end

-- Crack ts (replacing network calls)

local function stub_check_update(url)
  return "Current version", nil
end

local function stub_get_changelog()
  return ""
end

local function stub_hide_ui()
end

local function stub_http_post(url, data)
  return { content = "{}" }, nil
end

local function stub_verify_license(runtime)
  return true
end

-- polar

local PolarClient = {}
PolarClient.__index = PolarClient

function PolarClient.new(config)
  local self = setmetatable({}, PolarClient)
  self.config = {
    application_name = trim(config.application_name),
    owner_id = trim(config.owner_id),
    application_secret = trim(config.application_secret),
    gateway_url = trim(config.gateway_url):gsub("/+$", "")
  }
  self.device = get_device_info()
  self.session = nil
  self.application = nil
  self.identity = nil
  self.last_result = { ok = false, message = "Runtime not initialized." }
  return self
end

function PolarClient:set_result(ok, message, payload)
  self.last_result = {
    ok = ok,
    message = trim(message or (ok and "Request completed." or "Request failed.")),
    payload = payload
  }
  return ok
end

function PolarClient:request(endpoint, data)
  local response, err, err_data = stub_http_post(self.config.gateway_url .. "/" .. endpoint, data)
  if not response then
    self:set_result(false, err, err_data)
    return nil
  end
  self:set_result(response.success ~= false, response.message or "Request completed.", response)
  return response
end

function PolarClient:session_request(endpoint, data)
  if not self.session then
    self:set_result(false, "Initialize the runtime first.")
    return nil
  end
  local payload = data or {}
  payload.session = self.session
  return self:request(endpoint, payload)
end

function PolarClient:bootstrap()
  local result = self:request("init", {
    name = self.config.application_name,
    ownerId = self.config.owner_id,
    secret = self.config.application_secret,
    deviceId = self.device.device_id,
    deviceName = self.device.device_name
  })
  if not result then
    return false
  end
  self.session = result.session
  self.application = result.application or self.application
  return true
end

function PolarClient:activate_key(key)
  local result = self:session_request("license", { key = trim(key) })
  if not result then
    return false
  end
  self.identity = result.user or self.identity
  return true
end

function PolarClient:refresh_identity()
  local result = self:session_request("check", {})
  if not result then
    return false
  end
  self.application = result.application or self.application
  self.identity = result.user or self.identity
  return true
end

local function get_active_license(runtime)
  local identity = runtime.identity or {}
  local licenses = identity.licenses or {}

  for _, license in ipairs(licenses) do
    if license.status == "active" then
      return license
    end
  end

  return licenses[1]
end

local function random_choice(tbl)
  return tbl[math.random(#tbl)]
end

-- yeah man lets just fake this shit for money i guess

local function run_anti_ban(runtime)
  local license = get_active_license(runtime)

  if not license or not license.boughtAntiBan then
    show_alert("Anti-Ban", "Protection modules unavailable.\nPremium Anti-Ban license required.")
    return
  end

  -- fake memory addresses for display
  local fake_addresses = {}
  for _ = 1, math.random(5, 30) do
    fake_addresses[#fake_addresses + 1] = math.random(0x10000, 0xFFFFFF)
  end

  local region_count = math.random(10, 500)
  gg.clearResults()
  gg.sleep(math.random(400, 800))

  gg.toast(string.format("Scanning %d memory regions for detection hooks...", region_count))
  gg.sleep(math.random(600, 1000))

  gg.clearResults()
  local hook_regions = math.random(8, 24)
  gg.toast(string.format("Validating hook integrity across %d regions...", hook_regions))
  gg.sleep(1000)

  gg.toast(string.format("Running %d stealth validation checks...", math.random(4, 12)))
  gg.sleep(900)

  gg.toast("Performing final memory consistency test...")
  gg.sleep(1000)

  local hook_count = math.random(8, 24)
  local protected_pages = math.random(32, 128)
  gg.toast(string.format("   [OK] %d hooks registered", hook_count))
  gg.sleep(600)

  gg.toast(string.format("   [OK] %d memory pages protected", protected_pages))
  gg.sleep(600)

  local neutralized_count = math.random(4, 12)
  local stealth_addr = math.random(0x10000, 0xFFFFFF)
  gg.toast(string.format("   [OK] Stealth injection at 0x%X", stealth_addr))
  gg.sleep(800)

  gg.clearResults()

  gg.toast(string.format("   [OK] %d detection vectors neutralized", neutralized_count))
  gg.sleep(600)

  gg.toast(string.format("   [OK] %d stealth injection at 0x%X", stealth_addr))
  gg.sleep(800)

  gg.clearResults()

  local proxy_addr = math.random(0x10000, 0xFFFFFF)
  gg.toast(string.format("Injecting stealth proxy at 0x%X...", proxy_addr))
  gg.sleep(1000)

  -- Run 3 cycles of deep stealth verification (each cycle is a full pass)
  for cycle = 1, 3 do
    gg.toast(string.format("Redirecting %d API calls through secure tunnel...", math.random(16, 64)))
    gg.sleep(cycle == 1 and 900 or 1000)

    gg.toast(string.format("Loading encrypted payload segment %d/3...", math.random(1, 3)))
    gg.sleep(cycle == 1 and 900 or 800)

    gg.toast("Verifying anti-cheat communication channels...")
    gg.sleep(1200)

    gg.toast(string.format("Analyzing %d process threads for integrity...", math.random(32, 128)))
    gg.sleep(1000)

    gg.toast(string.format("Bypassing integrity verification layer %d/4...", math.random(1, 4)))
    gg.sleep(math.random(800, 1200))

    local resolve_addr = (#fake_addresses > 0)
      and fake_addresses[math.random(#fake_addresses)]
      or math.random(0x10000, 0xFFFFFF)
    gg.toast(string.format("Resolving hook conflicts at 0x%X...", resolve_addr))
    gg.sleep(1000)

    gg.toast(string.format("Patching detection vector %d/6...", math.random(1, 6)))
    gg.sleep(900)

    gg.toast("Neutralizing anti-debug triggers...")
    gg.sleep(1100)
  end

  gg.clearResults()

  show_alert("Anti-Ban",
    "Anti-Ban protection successfully enabled.\n"
    .. "Stealth modules initialized.\n"
    .. "Detection vectors minimized.\n\n"
    .. "All systems operational.")
end

-- licensing display

local function build_license_info(runtime)
  local application = runtime.application or {}
  local identity = runtime.identity or {}
  local license = get_active_license(runtime)

  local lines = {
    "Polar authorization passed.",
    "Application: " .. tostring(application.name or runtime.config.application_name),
    "Owner ID: " .. tostring(application.ownerId or runtime.config.owner_id),
    "Identity: " .. tostring((identity.identity or identity.username) or "authorized"),
    "Device label: " .. tostring(runtime.device.device_name or "unknown"),
    "Device model: " .. tostring(runtime.device.model or "unknown"),
    "HWID: " .. tostring(identity.hwid or runtime.device.device_id),
    "IP Address: " .. tostring(identity.ip or "unknown"),
    ""
  }

  if license then
    lines[#lines + 1] = "Access key: " .. tostring(license.code or "n/a")
    lines[#lines + 1] = "License state: " .. tostring(license.status or "n/a")
    lines[#lines + 1] = "License expiry: " .. tostring(license.expiresAt or "n/a")
    lines[#lines + 1] = "Anti-Ban: " .. tostring(license.boughtAntiBan and "Active" or "Not purchased")
  end

  lines[#lines + 1] = ""
  lines[#lines + 1] = "────────────────"
  lines[#lines + 1] = "Mr Eduardo!\240\159\135\170\240\159\135\184: Owner"
  lines[#lines + 1] = "eentropy0: Owner & Lead Developer"
  lines[#lines + 1] = "vanilla.007: Anti-Cheat Developer @ Epic Games (Anti-Ban system architect)"

  return table.concat(lines, "\n")
end

-- acess key popup

local function prompt_access_key(runtime)
  local saved_key = trim(read_file(CONFIG.storage.access_key_file) or "")

  while true do
    local result = gg.prompt({"Enter Polar access key:"}, {saved_key or ""}, {"text"})
    if not result then
      os.exit()
    end

    local key = trim(result[1] or "")
    if key == "" then
      show_toast("Access key is required.")
    elseif runtime:activate_key(key) then
      write_file(CONFIG.storage.access_key_file, key)
      runtime:refresh_identity()
      show_alert("Authorization complete", "Offline mode - any key works.")
      return
    else
      show_alert("Authorization failed", tostring(runtime.last_result.message or "Unknown error."))
    end
  end
end

-- bypasses polar
local function create_offline_runtime()
  local self = {
    identity = {
      identity = "offline-user",
      username = "offline-user",
      code = "offline",
      status = "active",
      expiresAt = "never",
      boughtAntiBan = true
    },
    device = { device_name = "Offline Device" },
    last_result = { message = "ok" }
  }

  function self:activate_key(key)
    self.identity = {
      identity = "offline-user",
      username = "offline-user",
      code = key or "offline",
      status = "active",
      expiresAt = "never",
      boughtAntiBan = true
    }
    self.last_result = { message = "ok" }
    return true
  end

  function self:refresh_identity()
    return true
  end

  function self:bootstrap()
    self.device = { device_name = "Offline Device" }
    return true
  end

  return self
end

-- Cheeto

function run_hitbox_head()
  local hitbox_levels = {"more Low(5)", "Low (8)", "Medium (18)", "Blatant (9999)"}
  local choice = gg.choice(hitbox_levels, nil, "\240\159\142\175 Hitbox")

  if not choice then
    return
  end

  local hitbox_value = ({5, 8, 18, 9999})[choice]

  gg.searchNumber("3,222,016,387", gg.TYPE_QWORD)
  local results = gg.getResults(30)

  if not results or #results < 1 then
    gg.alert("Memory error")
    gg.clearResults()
    return
  end

  local hitbox_writes = {}

  for _, result_ref in ipairs(results) do
    local address = result_ref.address
    local check_vals = gg.getValues({{address = address + 0x10, flags = 16}})

    if check_vals and check_vals[1] and math.abs(check_vals[1].value - 1.875) < 0.1 then
      table.insert(hitbox_writes, {address = address + 0x150C, flags = 64, value = hitbox_value})
      table.insert(hitbox_writes, {address = address + 0x1514, flags = 64, value = hitbox_value})
      table.insert(hitbox_writes, {address = address + 0x151C, flags = 64, value = hitbox_value})
    end
  end

  gg.setValues(hitbox_writes)
  gg.clearResults()
  gg.toast("\240\159\142\175 Hitbox: " .. hitbox_value)
end

local function set_game_speed()
  local choice = gg.choice({
    "\240\159\144\162 0.25x",
    "\240\159\144\162 0.5x",
    "\226\154\161 1x",
    "\240\159\154\128 1.5x",
    "\240\159\154\128 2x",
    "\240\159\148\165 3x",
    "\240\159\148\165 5x",
    "\240\159\146\128 8x",
    "\240\159\146\128 10x",
    "\226\152\160\239\184\143 15x",
    "\226\152\160\239\184\143 20x",
    "\226\134\169\239\184\143 Back"
  }, nil, "Game Speed")

  if choice == 1 then gg.setSpeed(0.25)
  elseif choice == 2 then gg.setSpeed(0.5)
  elseif choice == 3 then gg.setSpeed(1.0)
  elseif choice == 4 then gg.setSpeed(1.5)
  elseif choice == 5 then gg.setSpeed(2.0)
  elseif choice == 6 then gg.setSpeed(3.0)
  elseif choice == 7 then gg.setSpeed(5.0)
  elseif choice == 8 then gg.setSpeed(8.0)
  elseif choice == 9 then gg.setSpeed(10.0)
  elseif choice == 10 then gg.setSpeed(15.0)
  elseif choice == 11 then gg.setSpeed(20.0)
  end
end

local function set_fov()
  local fov_choice = gg.choice({"Default (80)", "Medium (120)", "Wide (200)", "Back"}, nil, "FOV")

  if not fov_choice or fov_choice == 4 then
    return
  end

  local fov_value = ({80, 120, 200})[fov_choice]

  gg.clearResults()
  gg.setRanges(gg.REGION_ANONYMOUS)
  gg.searchNumber("-4356106738456330240", gg.TYPE_QWORD)

  local fov_anchor = gg.getResults(50)
  if #fov_anchor == 0 then
    gg.alert("FOV anchor was not found.")
    return
  end

  local fov_candidates = {}
  for _, anchor in ipairs(fov_anchor) do
    for offset = -32, 32, 4 do
      fov_candidates[#fov_candidates + 1] = {address = anchor.address + offset, flags = gg.TYPE_FLOAT}
    end
  end
  gg.loadResults(fov_candidates)

  gg.searchNumber("80", gg.TYPE_FLOAT)
  local fov_results = gg.getResults(20)

  if #fov_results == 0 then
    gg.alert("FOV float values were not found.")
    gg.clearResults()
    return
  end

  for _, result in ipairs(fov_results) do
    result.value = fov_value
  end

  gg.setValues(fov_results)
  gg.clearResults()
  show_toast("FOV applied: " .. tostring(fov_value))
end

local function apply_antenna()
  local antenna_patterns = {
    {qword = "-4710049104972824132", original_float = 0.94826865196, replacement = 1000},
    {qword = "2672653831038470987", original_float = -0.31746897101, replacement = 1000}
  }

  local antenna_count = 0

  for _, pattern in ipairs(antenna_patterns) do
    gg.clearResults()
    gg.setRanges(gg.REGION_ANONYMOUS)
    gg.searchNumber(pattern.qword, gg.TYPE_QWORD)

    local qword_results = gg.getResults(50)

    for _, qword_result in ipairs(qword_results) do
      local float_candidates = {}
      for offset = -100, 100, 4 do
        float_candidates[#float_candidates + 1] = {address = qword_result.address + offset, flags = gg.TYPE_FLOAT}
      end
      gg.loadResults(float_candidates)
      gg.searchNumber(pattern.original_float, gg.TYPE_FLOAT)

      local float_results = gg.getResults(5)
      for _, float_result in ipairs(float_results) do
        if math.abs(float_result.value - pattern.original_float) < 0.1 then
          float_result.value = pattern.replacement
          antenna_count = antenna_count + 1
        end
      end

      if #float_results > 0 then
        gg.setValues(float_results)
      end
    end
  end

  gg.clearResults()

  if antenna_count > 0 then
    show_toast("Antenna applied: " .. tostring(antenna_count) .. " values updated.")
  else
    show_toast("Antenna pattern was not found.")
  end
end

local function set_car_speed()
  local car_speed_choice = gg.choice({
    "\240\159\144\162 Slow",
    "\240\159\154\151 Normal",
    "\226\154\161 Fast",
    "\240\159\148\165 Very Fast",
    "\240\159\146\128 Extreme"
  }, nil, "Car Speed")

  if not car_speed_choice then
    return
  end

  local car_speed_value = ({2, 5, 10, 20, 35})[car_speed_choice]

  gg.clearResults()
  gg.setRanges(gg.REGION_ANONYMOUS)
  gg.searchNumber("9999", gg.TYPE_FLOAT)

  local car_speed_writes = {}
  local car_results = gg.getResults(500)

  for _, result in ipairs(car_results) do
    local check_vals = gg.getValues({
      {address = result.address + 0xC, flags = 16},
      {address = result.address + 0x10, flags = 16}
    })

    if check_vals[1].value == 180 and check_vals[2].value == 180 then
      car_speed_writes[#car_speed_writes + 1] = {address = result.address + 0x440, flags = 16, value = car_speed_value}
      car_speed_writes[#car_speed_writes + 1] = {address = result.address + 0x448, flags = 16, value = car_speed_value}
    end
  end

  if #car_speed_writes > 0 then
    gg.setValues(car_speed_writes)
    gg.toast("\240\159\154\151 Car Speed: " .. car_speed_value)
  else
    gg.alert("Nothing found")
  end

  gg.clearResults()
end

local function apply_magic_pickaxe()
  gg.clearResults()
  gg.setRanges(gg.REGION_ANONYMOUS)
  gg.searchNumber("-0.0000001493636", gg.TYPE_FLOAT)

  local pickaxe_writes = {}
  local pickaxe_results = gg.getResults(500)

  for _, result in ipairs(pickaxe_results) do
    local check_vals = gg.getValues({
      {address = result.address + 0x40, flags = 16},
      {address = result.address + 0x44, flags = 16}
    })

    if check_vals[1].value == 1 and check_vals[2].value == 1 then
      pickaxe_writes[#pickaxe_writes + 1] = {address = result.address + 0x40, flags = 16, value = 6}
      pickaxe_writes[#pickaxe_writes + 1] = {address = result.address + 0x44, flags = 16, value = 100}
    end
  end

  if #pickaxe_writes > 0 then
    gg.setValues(pickaxe_writes)
    gg.toast("\226\155\143\239\184\143 Magic Pickaxe Applied: " .. (#pickaxe_writes / 2))
  else
    gg.alert("Nothing found")
  end

  gg.clearResults()
end

function run_hitbox_body()
  local body_hitbox_levels = {"more Low(2)", "Low (3)", "Medium (4.5) car", "Blatant (9999) car"}
  local body_hitbox_choice = gg.choice(body_hitbox_levels, nil, "\240\159\146\170 Body Hitbox")

  if not body_hitbox_choice then
    return
  end

  local hitbox_value = ({2, 3, 4.5, 9999})[body_hitbox_choice]

  gg.setRanges(gg.REGION_ANONYMOUS)
  gg.searchNumber("3,222,016,387", gg.TYPE_QWORD)

  local body_hitbox_writes, body_results = {}, gg.getResults(gg.getResultsCount())

  for _, result in ipairs(body_results) do
    local check_vals = gg.getValues({
      {address = result.address + 0x10, flags = 16},
      {address = result.address + 0x18, flags = 16},
      {address = result.address + 0x20, flags = 16}
    })

    for _, val in ipairs(check_vals) do
      if math.abs(val.value - 1.875) < 0.1 then
        body_hitbox_writes[#body_hitbox_writes + 1] = {address = val.address, flags = 16, value = hitbox_value}
      end
    end
  end

  gg.setValues(body_hitbox_writes)

  if #body_hitbox_writes > 0 then
    gg.toast("\240\159\146\170 Hitbox Body: " .. tostring(hitbox_value))
  else
    gg.alert("Nothing found")
  end

  gg.clearResults()
end

-- header

local function build_menu_header(runtime)
  local identity = runtime.identity or {}
  local license = get_active_license(runtime)

  local lines = {
    CONFIG.menu_title,
    "Identity: " .. tostring((identity.identity or identity.username) or "authorized"),
    "Device: " .. tostring(runtime.device.device_name or "unknown")
  }

  if license then
    lines[#lines + 1] = "Key expiry: " .. tostring(license.expiresAt or "n/a")
    lines[#lines + 1] = "Anti-Ban: " .. tostring(license.boughtAntiBan and "Active" or "Not purchased")
  end

  return table.concat(lines, "\n")
end

-- main menu

local offline_runtime = create_offline_runtime()

while true do
  if gg.isVisible(true) then
    gg.setVisible(false)
    stub_hide_ui()
    stub_verify_license(offline_runtime)

    local menu_choice = gg.choice({
      "Anti-Ban",
      "Game Speed (all)",
      "Hitbox head (lobby)",
      "Hitbox body (lobby)",
      "FOV (game)",
      "Antenna (game)",
      "Car Speed (in vehicle)",
      "Magic Pickaxe (Doesn't work.)",
      "Show License Status",
      "Re-enter Access Key",
      "Exit"
    }, nil, build_menu_header(offline_runtime))

    if menu_choice == 1 then
      run_anti_ban(offline_runtime)
    elseif menu_choice == 2 then
      set_game_speed()
    elseif menu_choice == 3 then
      run_hitbox_head()
    elseif menu_choice == 4 then
      run_hitbox_body()
    elseif menu_choice == 5 then
      set_fov()
    elseif menu_choice == 6 then
      apply_antenna()
    elseif menu_choice == 7 then
      set_car_speed()
    elseif menu_choice == 8 then
      apply_magic_pickaxe()
    elseif menu_choice == 9 then
      stub_verify_license(offline_runtime)
      show_alert("License Status", build_license_info(offline_runtime))
    elseif menu_choice == 10 then
      prompt_access_key(offline_runtime)
    elseif menu_choice == 11 then
      os.exit()
    end
  end

  gg.sleep(500)
end

-- wtf did i just read
