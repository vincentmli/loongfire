-- Load modules
local ffi = require("ffi")
local sqlite3 = require("lsqlite3")

-- Get access to the C interface
local C = ffi.C

local DB_PATH = "/var/lib/knot-resolver/leases.db"
local TTL = 60

local M = {}
local db
local sql_fwd
local sql_rev

-- Prepares a lookup query that ignores any leases that have ended
local function prepare(column, condition)
	local stmt = db:prepare(string.format(
		"SELECT %s FROM leases WHERE %s AND (expires IS NULL OR "
			.. "expires > CAST(strftime('%%s', 'now') AS INTEGER)) LIMIT 1",
		column, condition
	))

	if stmt then
		return stmt
	end

	-- The database might not have been migrated, yet
	log_warn(C.LOG_GRP_RESOLVER,
		"leases: Cannot check when leases end: " .. db:errmsg())

	return db:prepare(string.format(
		"SELECT %s FROM leases WHERE %s LIMIT 1", column, condition
	))
end

-- Initializes the module
function M.init()
	-- Open the database
	db = sqlite3.open(DB_PATH, sqlite3.OPEN_READONLY)

	-- Fail if we cannot open the database
	if not db then
		log_error(C.LOG_GRP_RESOLVER, "leases: Failed to open " .. DB_PATH)
		return -1
	end

	-- Never write to the database
	db:exec("PRAGMA query_only = 1")

	-- Prepare the forward lookup query
	sql_fwd = prepare("address", "hostname = ?1 COLLATE NOCASE")

	-- Prepare the reverse lookup query
	sql_rev = prepare("hostname", "address = ?1")
end

-- Cleans up the module
function M.deinit()
	-- Cleanup the statements
	if sql_fwd then
		sql_fwd:finalize()
	end
	if sql_rev then
		sql_rev:finalize()
	end

	-- Close the database
	if db then
		db:close()
	end
end

-- Parses an IPv4 address from the reverse pointer query name
local function address_from_reverse_pointer(qname)
	local d, c, b, a = qname:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)%.in%-addr%.arpa%.$")

	-- Return nil if we could not parse the name
	if not a or not b or not c or not d then
		return
	end

	-- Concatenate the address
	return string.format("%s.%s.%s.%s", a, b, c, d)
end

-- Runs a prepared statement and returns the first column of the first row.
-- The statement is reset straight away so that we don't keep a read
-- transaction open, which would prevent the WAL from being checkpointed.
local function query_one(stmt, value)
	local result

	-- We cannot answer anything if the statement could not be prepared
	if not stmt then
		return
	end

	-- Bind the value
	stmt:bind_values(value)

	-- Execute the statement
	if stmt:step() == sqlite3.ROW then
		result = stmt:get_value(0)
	end

	-- Reset the statement to end the read transaction
	stmt:reset()

	return result
end

local function lookup_fwd(hostname)
	local address = query_one(sql_fwd, hostname)

	-- Convert the address to wire format
	if address then
		return kres.str2ip(address)
	end
end

local function lookup_rev(qname)
	-- Parse the address from the query name
	local address = address_from_reverse_pointer(qname)

	-- Fail if we could not parse the address
	if not address then
		return
	end

	local hostname = query_one(sql_rev, address)

	-- Convert the hostname to wire format
	if hostname then
		return todname(hostname)
	end
end

-- Function that will try to answer the query
function M.answer()
	return function(state, req)
		-- Fetch the current query
		local query = req:current()

		-- Fetch the query name
		local qname = kres.dname2str(query.sname)

		-- Fetch the query type
		local qtype = query.stype

		-- Log action
		log_debug(
			C.LOG_GRP_RESOLVER, string.format("Called for %s (%d)", qname, qtype)
		)

		local answer = {}
		local exists = false

		-- Is this a reverse lookup?
		if qname:match("%.in%-addr%.arpa%.$") then
			local hostname = lookup_rev(qname)

			if hostname then
				exists = true

				if qtype == kres.type.PTR then
					answer[qtype] = { rdata = hostname, ttl = TTL }
				end
			end

		-- Otherwise this is a forward lookup
		else
			local address = lookup_fwd(qname)

			if address then
				exists = true

				if qtype == kres.type.A then
					answer[qtype] = { rdata = address, ttl = TTL }
				end
			end
		end

		-- If the name is unknown, we do nothing so that the query can be answered
		-- by another source (e.g. static hosts) or the upstream servers
		if not exists then
			return
		end

		-- Otherwise we send the answer (or NODATA if we have nothing for this
		-- query type)
		answer = policy.ANSWER(answer, true)

		-- Pass the state and request
		return answer(state, req)
	end
end

return M
