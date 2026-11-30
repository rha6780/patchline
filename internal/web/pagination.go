package web

import (
	"net/url"
	"strconv"

	"github.com/rha6780/patchline/internal/i18n"
)

const findingsPageSize = 100

type pageLinks struct {
	Previous, Next, Summary string
	Offset                  int
}

type emptyFindings struct {
	Message, Action, URL string
}

func paginate(path string, filters url.Values, requestedPage string, total, size int, l i18n.Lang) pageLinks {
	page, _ := strconv.Atoi(requestedPage)
	last := max(1, (total+size-1)/size)
	page = min(max(page, 1), last)
	offset := (page - 1) * size
	result := pageLinks{Offset: offset}
	if total > 0 {
		result.Summary = l.T("ui.result_range", offset+1, min(offset+size, total), total)
	}
	pageURL := func(n int) string {
		q := url.Values{}
		for key, values := range filters {
			if key != "page" {
				q[key] = values
			}
		}
		if n > 1 {
			q.Set("page", strconv.Itoa(n))
		}
		if encoded := q.Encode(); encoded != "" {
			return path + "?" + encoded
		}
		return path
	}
	if page > 1 {
		result.Previous = pageURL(page - 1)
	}
	if page < last {
		result.Next = pageURL(page + 1)
	}
	return result
}
