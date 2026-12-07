/*#############################################################################
#                                                                             #
# IPFire.org - A linux based firewall                                         #
# Copyright (C) 2007-2021  IPFire Team  <info@ipfire.org>                     #
#                                                                             #
# This program is free software: you can redistribute it and/or modify        #
# it under the terms of the GNU General Public License as published by        #
# the Free Software Foundation, either version 3 of the License, or           #
# (at your option) any later version.                                         #
#                                                                             #
# This program is distributed in the hope that it will be useful,             #
# but WITHOUT ANY WARRANTY; without even the implied warranty of              #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the               #
# GNU General Public License for more details.                                #
#                                                                             #
# You should have received a copy of the GNU General Public License           #
# along with this program.  If not, see <http://www.gnu.org/licenses/>.       #
#                                                                             #
#############################################################################*/

// All available time ranges
const rrdimg_ranges = ["hour", "day", "week", "month", "year"];

// The time range of all graphs on the page
let rrdimg_range = "day";

// Timer that reloads all graphs
let rrdimg_timer = undefined;

// The length of all time ranges (in seconds)
const rrdimg_range_lengths = {
	"hour"  : 3600,
	"day"   : 86400,
	"week"  : 7 * 86400,
	"month" : 31 * 86400,
	"year"  : 366 * 86400,
};

// Document loaded: Select the time range from the URL and load all graphs
$(function() {
	// Hide any time ranges for which no graph on the page has any data
	_rrdimg_hideRanges();

	const range = new URLSearchParams(window.location.search).get("range");

	_rrdimg_setRange(range);

	// Change the time range when a button is being clicked
	$('nav.graph-ranges').on('click', 'button[data-range]', function() {
		_rrdimg_setRange(this.dataset.range, true);
	});

	// Render all graphs again in their new size when the window is being resized
	let resizeTimer = undefined;

	$(window).on('resize', function() {
		window.clearTimeout(resizeTimer);
		resizeTimer = window.setTimeout(_rrdimg_resize, 250);
	});

	// Load any graphs in a details section once it is being opened
	$('details').on('toggle', function() {
		if (this.open) {
			$(this).find('div.graph').each(function() {
				_rrdimg_reload($(this));
			});
		}
	});
});

//--- Internal functions ---

// Returns all time ranges that at least one graph on the page has data for
function _rrdimg_availableRanges() {
	let retention = 0;

	$('div.graph').each(function() {
		// Graphs that don't tell can show any range
		const r = parseInt(this.dataset.retention);

		retention = Math.max(retention, isNaN(r) ? Infinity : r);
	});

	// Show everything if there are no graphs
	if (!retention) {
		return rrdimg_ranges;
	}

	return rrdimg_ranges.filter(range => rrdimg_range_lengths[range] <= retention);
}

// Hides the buttons of all time ranges that cannot be shown
function _rrdimg_hideRanges() {
	const available = _rrdimg_availableRanges();

	$('nav.graph-ranges button[data-range]').each(function() {
		$(this).closest('li').toggle(available.includes(this.dataset.range));
	});
}

// Sets the time range of all graphs, reloads them and starts automatic reloading
// range: time range (day, hour, ...)
// updateURL: stores the range in the URL so that it can be bookmarked or shared
function _rrdimg_setRange(range, updateURL = false) {
	// Check range parameter, default to "day" on error
	if (! _rrdimg_availableRanges().includes(range)) {
		range = "day";
	}

	rrdimg_range = range;

	// Update button highlighting
	$('nav.graph-ranges button').removeClass('selected');
	$(`nav.graph-ranges button[data-range="${range}"]`).addClass('selected');

	// Store the range in the URL without reloading the page
	if (updateURL) {
		const url = new URL(window.location.href);
		url.searchParams.set("range", range);

		window.history.replaceState(window.history.state, "", url);
	}

	// Clear pending reload timer to prevent multiple image reloads
	if (rrdimg_timer !== undefined) {
		window.clearInterval(rrdimg_timer);
		rrdimg_timer = undefined;
	}

	// Determine auto reload interval (in seconds),
	// interval = 0 disables auto reloading
	let interval = 0;
	switch (range) {
		case 'hour':
			interval = 60;
			break;

		case 'day':
		case 'week':
			interval = 300;
			break;
	}

	// Start reload timer
	if (interval > 0) {
		rrdimg_timer = window.setInterval(_rrdimg_reloadAll, interval * 1000);
	}

	_rrdimg_reloadAll();
}

// Reloads all graphs on the page
function _rrdimg_reloadAll() {
	$('div.graph').each(function() {
		_rrdimg_reload($(this));
	});
}

// Reloads all graphs whose size has changed
function _rrdimg_resize() {
	$('div.graph').each(function() {
		const graphBox = $(this);
		const size = _rrdimg_size(graphBox);

		if (graphBox.data('width') !== size.width || graphBox.data('height') !== size.height) {
			_rrdimg_reload(graphBox);
		}
	});
}

// Returns the size of the image as it is being shown on the page
// (the size is defined by the stylesheet)
function _rrdimg_size(graphBox) {
	const image = graphBox.children('img').get(0);

	return {
		width  : Math.round(image.clientWidth),
		height : Math.round(image.clientHeight),
	};
}

// Points the download links of a graph to the selected time range
// graphBox: jQuery object (graph element must be valid)
function _rrdimg_updateDownloads(graphBox) {
	const graph = graphBox.attr('data-graph');
	const object = graphBox.attr('data-object');

	graphBox.find('a[data-format]').each(function() {
		const params = new URLSearchParams({ graph: graph, range: rrdimg_range,
			format: this.dataset.format, download: 1 });
		if (object) {
			params.set("object", object);
		}

		this.href = `/cgi-bin/getrrdimage.cgi?${params}`;
	});
}

// Reload graph image, add timestamp to prevent caching
// graphBox: jQuery object (graph element must be valid)
function _rrdimg_reload(graphBox) {
	_rrdimg_updateDownloads(graphBox);

	// Don't load any graphs that are hidden in a closed details section
	if (graphBox.closest('details:not([open])').length) {
		return;
	}

	const graph = graphBox.attr('data-graph');
	const object = graphBox.attr('data-object');
	const timestamp = Date.now();

	// Render the image in the size that it is being shown
	const size = _rrdimg_size(graphBox);

	graphBox.data('width', size.width);
	graphBox.data('height', size.height);

	// Generate new image URL with timestamp
	const params = new URLSearchParams({ graph: graph, range: rrdimg_range, timestamp: timestamp });
	if (object) {
		params.set("object", object);
	}

	// Leave out the size if it is unknown so that the default will be used
	if (size.width && size.height) {
		params.set("width", size.width);
		params.set("height", size.height);
	}

	const imageUrl = `/cgi-bin/getrrdimage.cgi?${params}`;

	// Get graph image and set new URL
	graphBox.children('img').first().attr('src', imageUrl);
}
